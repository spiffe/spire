// brokerclient is the e2e test driver for the SPIFFE Broker API. It fetches
// its own SVID from the Workload API, then dials the agent's broker endpoint
// with mTLS and exercises the requested scenario (PID reference, Kubernetes
// object reference) against either the X.509-SVID or the WIT-SVID profile. It
// asserts either a specific SPIFFE ID in the response or a specific gRPC error
// code. WIT-SVIDs are also validated against the WIT bundles of the workload.
package main

import (
	"context"
	"crypto"
	"errors"
	"flag"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/spiffe/go-spiffe/v2/exp/bundle/witbundle"
	"github.com/spiffe/go-spiffe/v2/exp/proto/spiffe/broker"
	"github.com/spiffe/go-spiffe/v2/exp/svid/witsvid"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

var (
	workloadAPIAddr = flag.String("workload-api", "unix:///run/spire/agent-sockets/api.sock", "Workload API socket URI")
	brokerAddr      = flag.String("broker-addr", "unix:///run/spire/broker-sockets/broker.sock", "Broker API socket URI")
	trustDomain     = flag.String("trust-domain", "example.org", "Trust domain to authorize when dialing the broker")
	profile         = flag.String("profile", "x509", "SVID profile to exercise: x509|wit")
	requestSPIFFE   = flag.String("request-spiffe", "", "SPIFFE ID to request (wit profile only)")
	refType         = flag.String("ref-type", "", "Reference type: pid|object")
	pid             = flag.Int("pid", 0, "PID for pid reference")
	plural          = flag.String("plural", "", "K8s resource plural (e.g. pods, deployments, kustomizations)")
	group           = flag.String("group", "", "K8s resource group (e.g. core, apps, kustomize.toolkit.fluxcd.io)")
	namespace       = flag.String("namespace", "", "K8s object namespace")
	name            = flag.String("name", "", "K8s object name")
	uid             = flag.String("uid", "", "K8s object UID")
	expectedSPIFFE  = flag.String("expected-spiffe", "", "Expected SPIFFE ID in the response (omit when expecting an error)")
	expectErr       = flag.String("expect-err", "", "Expected gRPC code (e.g. PermissionDenied, Unavailable)")
	skipBrokerDial  = flag.Bool("skip-broker", false, "Only verify Workload API fetches an SVID; do not call the broker API")
)

func main() {
	flag.Parse()
	if err := run(); err != nil {
		log.Fatalf("brokerclient: %v", err)
	}
	log.Print("brokerclient: OK")
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	src, err := workloadapi.NewX509Source(ctx,
		workloadapi.WithClientOptions(workloadapi.WithAddr(*workloadAPIAddr)),
	)
	if err != nil {
		return fmt.Errorf("workload API: %w", err)
	}
	defer src.Close()

	own, err := src.GetX509SVID()
	if err != nil {
		return fmt.Errorf("get own SVID: %w", err)
	}
	log.Printf("own SPIFFE ID: %s", own.ID)

	if *skipBrokerDial {
		return nil
	}

	ref, err := buildReference()
	if err != nil {
		return err
	}

	td, err := spiffeid.TrustDomainFromString(*trustDomain)
	if err != nil {
		return fmt.Errorf("parse trust domain: %w", err)
	}
	tlsCfg := tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeMemberOf(td))

	conn, err := grpc.NewClient(*brokerAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
	)
	if err != nil {
		return fmt.Errorf("dial broker: %w", err)
	}
	defer conn.Close()

	client := broker.NewAPIClient(conn)
	ctx = metadata.AppendToOutgoingContext(ctx, "broker.spiffe.io", "true")

	var ids []string
	switch *profile {
	case "x509":
		ids, err = fetchX509SVIDs(ctx, client, ref)
	case "wit":
		ids, err = fetchWITSVIDs(ctx, client, ref, td)
	default:
		return fmt.Errorf("unknown profile %q", *profile)
	}
	if err != nil {
		return checkErr(err)
	}
	return checkResponse(ids)
}

// fetchX509SVIDs returns the SPIFFE IDs of the X.509-SVIDs in the first
// response.
func fetchX509SVIDs(ctx context.Context, client broker.APIClient, ref *broker.WorkloadReference) ([]string, error) {
	stream, err := client.SubscribeToX509SVID(ctx, &broker.SubscribeToX509SVIDRequest{Reference: ref})
	if err != nil {
		return nil, err
	}
	resp, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(resp.Svids))
	for _, svid := range resp.Svids {
		ids = append(ids, svid.SpiffeId)
	}
	return ids, nil
}

// fetchWITSVIDs returns the SPIFFE IDs of the WIT-SVIDs in the first response,
// after validating them against the WIT bundle of the trust domain.
func fetchWITSVIDs(ctx context.Context, client broker.APIClient, ref *broker.WorkloadReference, td spiffeid.TrustDomain) ([]string, error) {
	svidStream, err := client.SubscribeToWITSVID(ctx, &broker.SubscribeToWITSVIDRequest{
		Reference: ref,
		SpiffeId:  *requestSPIFFE,
	})
	if err != nil {
		return nil, err
	}
	svidResp, err := svidStream.Recv()
	if err != nil {
		return nil, err
	}

	bundleStream, err := client.SubscribeToWITBundles(ctx, &broker.SubscribeToWITBundlesRequest{Reference: ref})
	if err != nil {
		return nil, err
	}
	bundleResp, err := bundleStream.Recv()
	if err != nil {
		return nil, err
	}
	bundle, err := witbundle.Parse(td, []byte(bundleResp.Bundles[td.IDString()]))
	if err != nil {
		return nil, fmt.Errorf("parse WIT bundle: %w", err)
	}

	ids := make([]string, 0, len(svidResp.Svids))
	for _, svid := range svidResp.Svids {
		if err := validateWITSVID(svid, bundle); err != nil {
			return nil, fmt.Errorf("validate WIT-SVID %s: %w", svid.SpiffeId, err)
		}
		ids = append(ids, svid.SpiffeId)
	}
	return ids, nil
}

func validateWITSVID(svid *broker.WITSVID, bundle *witbundle.Bundle) error {
	parsed, err := witsvid.ParseAndValidate(svid.WitSvid, bundle)
	if err != nil {
		return err
	}
	if parsed.ID.String() != svid.SpiffeId {
		return fmt.Errorf("token was issued to %s", parsed.ID)
	}

	var key jose.JSONWebKey
	if err := key.UnmarshalJSON([]byte(svid.WitSvidKey)); err != nil {
		return fmt.Errorf("parse private key: %w", err)
	}
	signer, ok := key.Key.(crypto.Signer)
	if !ok {
		return fmt.Errorf("unexpected private key type %T", key.Key)
	}
	publicKey, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !publicKey.Equal(parsed.PublicKey) {
		return errors.New("private key does not match the key bound to the token")
	}
	return nil
}

func buildReference() (*broker.WorkloadReference, error) {
	var packed *anypb.Any
	var err error
	switch *refType {
	case "pid":
		packed, err = anypb.New(&broker.WorkloadPIDReference{Pid: int32(*pid)})
	case "object":
		ref := &broker.KubernetesObjectReference{
			Type: &broker.KubernetesObjectType{Plural: *plural, Group: *group},
		}
		if *namespace != "" || *name != "" {
			ref.Key = &broker.KubernetesObjectKey{Namespace: *namespace, Name: *name}
		}
		if *uid != "" {
			ref.Uid = *uid
		}
		packed, err = anypb.New(ref)
	default:
		return nil, fmt.Errorf("unknown ref-type %q", *refType)
	}
	if err != nil {
		return nil, fmt.Errorf("packing reference: %w", err)
	}
	return &broker.WorkloadReference{Reference: packed}, nil
}

func checkErr(err error) error {
	code := status.Code(err).String()
	if *expectErr != "" {
		if code == *expectErr {
			log.Printf("got expected error code %s: %v", code, err)
			return nil
		}
		return fmt.Errorf("expected error code %s, got %s (%w)", *expectErr, code, err)
	}
	return fmt.Errorf("unexpected error (code %s): %w", code, err)
}

func checkResponse(ids []string) error {
	if *expectErr != "" {
		return fmt.Errorf("expected error %s, but got response with %d SVIDs", *expectErr, len(ids))
	}
	log.Printf("got %d SVIDs in response", len(ids))
	if *expectedSPIFFE == "" {
		if len(ids) == 0 {
			return errors.New("response carried no SVIDs")
		}
		return nil
	}
	if slices.Contains(ids, *expectedSPIFFE) {
		log.Printf("found expected SVID: %s", *expectedSPIFFE)
		return nil
	}
	return fmt.Errorf("expected SVID %s, response had: %v", *expectedSPIFFE, ids)
}
