package main

import (
	"context"
	"crypto/x509"
	"sync"
	"time"

	"github.com/andres-erbsen/clock"
	"github.com/go-jose/go-jose/v4"
	"github.com/sirupsen/logrus"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	bundlev1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/bundle/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"github.com/spiffe/spire/pkg/common/bundleutil"
	"github.com/spiffe/spire/pkg/common/util"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

const (
	DefaultServerAPIPollInterval = time.Second * 10
)

type ServerAPISourceConfig struct {
	Log          logrus.FieldLogger
	GRPCTarget   string
	PollInterval time.Duration
	Clock        clock.Clock

	// FetchBundle, if true, has the source also fetch the X.509 authorities,
	// refresh hint and sequence number, so that the full trust bundle is
	// available through FetchBundle. Otherwise only the JWT authorities are
	// fetched and FetchBundle never returns a bundle.
	FetchBundle bool
}

type ServerAPISource struct {
	log    logrus.FieldLogger
	clock  clock.Clock
	cancel context.CancelFunc

	fetchBundle bool

	mu           sync.RWMutex
	wg           sync.WaitGroup
	bundle       *types.Bundle
	spiffeBundle *spiffebundle.Bundle
	jwks         *jose.JSONWebKeySet
	modTime      time.Time
	pollTime     time.Time
}

func NewServerAPISource(config ServerAPISourceConfig) (*ServerAPISource, error) {
	if config.PollInterval <= 0 {
		config.PollInterval = DefaultServerAPIPollInterval
	}
	if config.Clock == nil {
		config.Clock = clock.New()
	}

	conn, err := util.NewGRPCClient(config.GRPCTarget)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &ServerAPISource{
		log:    config.Log,
		clock:  config.Clock,
		cancel: cancel,

		fetchBundle: config.FetchBundle,
	}

	s.wg.Go(func() {
		s.pollEvery(ctx, conn, config.PollInterval)
	})
	return s, nil
}

func (s *ServerAPISource) Close() error {
	s.cancel()
	s.wg.Wait()
	return nil
}

func (s *ServerAPISource) FetchKeySet() (*jose.JSONWebKeySet, time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.jwks == nil {
		return nil, time.Time{}, false
	}
	return s.jwks, s.modTime, true
}

func (s *ServerAPISource) FetchBundle() (*spiffebundle.Bundle, time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.spiffeBundle == nil {
		return nil, time.Time{}, false
	}
	return s.spiffeBundle, s.modTime, true
}

func (s *ServerAPISource) LastSuccessfulPoll() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pollTime
}

func (s *ServerAPISource) pollEvery(ctx context.Context, conn *grpc.ClientConn, interval time.Duration) {
	defer conn.Close()
	client := bundlev1.NewBundleClient(conn)

	s.log.WithField("interval", interval).Debug("Polling started")
	for {
		s.pollOnce(ctx, client)
		select {
		case <-ctx.Done():
			s.log.WithError(ctx.Err()).Debug("Polling done")
			return
		case <-s.clock.After(interval):
		}
	}
}

func (s *ServerAPISource) pollOnce(ctx context.Context, client bundlev1.BundleClient) {
	// Ensure the stream gets cleaned up
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	outputMask := &types.BundleMask{
		JwtAuthorities: true,
	}
	if s.fetchBundle {
		outputMask.X509Authorities = true
		outputMask.RefreshHint = true
		outputMask.SequenceNumber = true
	}

	bundle, err := client.GetBundle(ctx, &bundlev1.GetBundleRequest{
		OutputMask: outputMask,
	})
	if err != nil {
		s.log.WithError(err).Warn("Failed to fetch bundle")
		return
	}

	s.parseBundle(bundle)
	s.mu.Lock()
	s.pollTime = s.clock.Now()
	s.mu.Unlock()
}

func (s *ServerAPISource) parseBundle(bundle *types.Bundle) {
	// If the bundle hasn't changed, don't bother continuing
	s.mu.RLock()
	if s.bundle != nil && proto.Equal(s.bundle, bundle) {
		s.mu.RUnlock()
		return
	}
	s.mu.RUnlock()

	jwks := new(jose.JSONWebKeySet)
	for _, key := range bundle.JwtAuthorities {
		publicKey, err := x509.ParsePKIXPublicKey(key.PublicKey)
		if err != nil {
			s.log.WithError(err).WithField("kid", key.KeyId).Warn("Malformed public key in bundle")
			continue
		}

		jwks.Keys = append(jwks.Keys, jose.JSONWebKey{
			Key:   publicKey,
			KeyID: key.KeyId,
		})
	}

	// Convert the bundle into the SPIFFE representation served by the SPIFFE
	// bundle endpoint. If the conversion fails, hold on to the previously
	// converted bundle rather than serving a partial one.
	var spiffeBundle *spiffebundle.Bundle
	if s.fetchBundle {
		var err error
		spiffeBundle, err = spiffeBundleFromAPIBundle(bundle)
		if err != nil {
			s.log.WithError(err).Warn("Failed to convert bundle into SPIFFE trust bundle")
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.bundle = bundle
	s.jwks = jwks
	if spiffeBundle != nil {
		s.spiffeBundle = spiffeBundle
	}
	s.modTime = s.clock.Now()
}

// spiffeBundleFromAPIBundle converts a bundle returned by the SPIRE Server API
// into a SPIFFE trust bundle, preserving the refresh hint and sequence number.
func spiffeBundleFromAPIBundle(bundle *types.Bundle) (*spiffebundle.Bundle, error) {
	commonBundle, err := bundleutil.CommonBundleFromProto(bundle)
	if err != nil {
		return nil, err
	}
	return bundleutil.SPIFFEBundleFromProto(commonBundle)
}
