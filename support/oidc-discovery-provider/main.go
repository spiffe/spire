package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/spiffe/spire/pkg/common/diskcertmanager"
	spirelog "github.com/spiffe/spire/pkg/common/log"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/tlspolicy"
	"github.com/spiffe/spire/pkg/common/util"
	"github.com/spiffe/spire/pkg/common/version"
)

var (
	versionFlag = flag.Bool("version", false, "print version")
	configFlag  = flag.String("config", "oidc-discovery-provider.conf", "configuration file")
	expandEnv   = flag.Bool("expandEnv", false, "expand environment variables in config file")
)

func main() {
	flag.Parse()

	if *versionFlag {
		fmt.Println(version.Version())
		os.Exit(0)
	}

	if args := flag.Args(); len(args) > 0 {
		fmt.Fprintf(os.Stderr, "Error: unexpected arguments: %v\n", args)
		fmt.Fprintf(os.Stderr, "Usage of %s:\n", os.Args[0])
		flag.PrintDefaults()
		os.Exit(1)
	}

	if err := run(*configFlag, *expandEnv); err != nil {
		fmt.Fprintf(os.Stderr, "%+v\n", err)
		os.Exit(1)
	}
}

func run(configPath string, expandEnv bool) error {
	config, err := LoadConfig(configPath, expandEnv)
	if err != nil {
		return err
	}

	logOptions := []spirelog.Option{
		spirelog.WithLevel(config.LogLevel),
		spirelog.WithFormat(config.LogFormat),
	}
	if config.LogPath != "" {
		outputFile, err := spirelog.NewOutputFile(config.LogPath, config.LogFileRotation)
		if err != nil {
			return err
		}
		logOptions = append(logOptions, spirelog.WithReopenableOutputFile(outputFile))
	}

	log, err := spirelog.NewLogger(logOptions...)
	if err != nil {
		return err
	}
	defer log.Close()

	if cfg := config.LogFileRotation; cfg != nil && cfg.SizeRotationDisabled() {
		log.Warn("log_file_rotation is configured with max_size_mb = 0 and the provider has no way to trigger a rotation, so the log file will not be rotated")
	}

	deprecatedConfigFields := logrus.Fields{
		telemetry.Alert:     true,
		telemetry.AlertType: telemetry.DeprecatedConfigAlertType,
	}
	if config.ServingCertSource == nil && config.ACME != nil {
		log.WithFields(deprecatedConfigFields).Warn(`The acme section is deprecated and will be removed in a future release; use serving_cert_source "acme" instead`)
	}
	if config.ServingCertSource == nil && config.ServingCertFile != nil {
		log.WithFields(deprecatedConfigFields).Warn(`The serving_cert_file section is deprecated and will be removed in a future release; use serving_cert_source "cert_file" instead`)
	}

	if config.AllowInsecureScheme {
		log.Warn("allow_insecure_scheme is enabled. JWKS keys will be served over HTTP. Only enable this when the network path to the provider is trusted end-to-end (for example, when TLS is terminated at a trusted reverse proxy or load balancer on a private network)")
	}

	tlsPolicyLogger := spirelog.NewHCLogAdapter(log, "tlspolicy")
	tlsPolicy, err := tlspolicy.NewPolicy(false, config.TLSConfig, tlsPolicyLogger)
	if err != nil {
		return fmt.Errorf("invalid TLS config: %w", err)
	}
	tlspolicy.LogPolicy(tlsPolicy, tlsPolicyLogger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	source, err := newSource(log, config)
	if err != nil {
		return err
	}
	defer source.Close()

	domainPolicy, err := DomainAllowlist(config.Domains...)
	if err != nil {
		return err
	}

	var jwtIssuer *url.URL
	if config.JWTIssuer != "" {
		jwtIssuer, err = url.Parse(config.JWTIssuer)
		if err != nil {
			return err
		}
	}

	var jwksURI *url.URL
	if config.JWKSURI != "" {
		jwksURI, err = url.Parse(config.JWKSURI)
		if err != nil {
			return err
		}
	}

	var handler http.Handler
	handler, err = NewHandler(log, domainPolicy, source, config.AllowInsecureScheme, config.SetKeyUse, jwtIssuer, jwksURI, config.ServerPathPrefix, config.EnableSPIFFEBundleEndpoint, config.SigningAlgorithms)
	if err != nil {
		return err
	}
	if config.LogRequests {
		log.Info("Logging all requests")
		handler = logHandler(log, handler)
	}

	// The health checks are served before the listener is built so that /live
	// and /ready answer while the provider waits for its serving certificate
	// (e.g. for the first X509-SVID from the Workload API). /ready reports not
	// ready until the listener is up.
	var healthChecks *HealthChecksHandler
	if config.HealthChecks != nil {
		healthChecks = NewHealthChecksHandler(source, config)
		go func() {
			server := &http.Server{
				Addr:              fmt.Sprintf(":%d", config.HealthChecks.BindPort),
				Handler:           healthChecks,
				ReadHeaderTimeout: 10 * time.Second,
			}
			log.Error(server.ListenAndServe())
		}()
	}

	listener, err := buildNetListener(ctx, config, log, tlsPolicy)
	if err != nil {
		if ctx.Err() != nil {
			// Shutdown was requested while waiting for the listener (e.g. for
			// the first X509-SVID from the Workload API); not a failure.
			log.Info("Shutdown requested before the listener was ready")
			return nil
		}
		return err
	}

	defer func() {
		err := listener.Close()
		log.Error(err)
	}()

	if healthChecks != nil {
		healthChecks.SetListening()
	}

	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		if err := server.Shutdown(context.Background()); err != nil {
			log.Error(err)
		}
	}()

	return server.Serve(listener)
}

func buildNetListener(ctx context.Context, config *Config, log *spirelog.Logger, tlsPolicy tlspolicy.Policy) (listener net.Listener, err error) {
	switch {
	case config.InsecureAddr != "":
		listener, err = net.Listen("tcp", config.InsecureAddr)
		if err != nil {
			return nil, err
		}
		log.WithField("address", config.InsecureAddr).Warn("Serving HTTP (insecure)")
	case config.ListenSocketPath != "" || config.Experimental.ListenNamedPipeName != "":
		listener, err = listenLocal(config)
		if err != nil {
			return nil, err
		}
		log.WithFields(logrus.Fields{
			telemetry.Network: listener.Addr().Network(),
			telemetry.Address: listener.Addr().String(),
		}).Info("Serving HTTP")
	case config.ServingCertFile != nil:
		listener, err = newListenerWithServingCert(ctx, log, config, tlsPolicy)
		if err != nil {
			return nil, err
		}
		log.WithFields(
			logrus.Fields{
				telemetry.CertFilePath: config.ServingCertFile.CertFilePath,
				telemetry.Address:      config.ServingCertFile.KeyFilePath,
			}).Info("Serving HTTPS using certificate loaded from disk")
	case config.servingCertWorkloadAPI() != nil:
		listener, err = newWorkloadAPIListener(ctx, log, config, tlsPolicy)
		if err != nil {
			return nil, err
		}
		log.WithField(telemetry.Address, listener.Addr().String()).Info("Serving HTTPS using an X509-SVID obtained from the Workload API")
	default:
		listener, err = newACMEListener(log, config, tlsPolicy)
		if err != nil {
			return nil, err
		}
		log.Info("Serving HTTPS via ACME")
	}
	return listener, nil
}

func newSource(log logrus.FieldLogger, config *Config) (JWKSSource, error) {
	switch {
	case config.ServerAPI != nil:
		return NewServerAPISource(ServerAPISourceConfig{
			Log:          log,
			GRPCTarget:   config.getServerAPITargetName(),
			PollInterval: config.ServerAPI.PollInterval,
			FetchBundle:  config.EnableSPIFFEBundleEndpoint,
		})
	case config.WorkloadAPI != nil:
		workloadAPIAddr, err := config.getWorkloadAPIAddr()
		if err != nil {
			return nil, err
		}
		return NewWorkloadAPISource(WorkloadAPISourceConfig{
			Log:          log,
			Addr:         workloadAPIAddr,
			PollInterval: config.WorkloadAPI.PollInterval,
			TrustDomain:  config.WorkloadAPI.TrustDomain,
			FetchBundle:  config.EnableSPIFFEBundleEndpoint,
		})
	case config.File != nil:
		return NewFileSource(FileSourceConfig{
			Log:          log,
			Path:         config.File.Path,
			PollInterval: config.File.PollInterval,
		}), nil
	default:
		// This is defensive; LoadConfig should prevent this from happening.
		return nil, errors.New("no source has been configured")
	}
}

func newListenerWithServingCert(ctx context.Context, logger logrus.FieldLogger, config *Config, tlsPolicy tlspolicy.Policy) (net.Listener, error) {
	certManager, err := diskcertmanager.New(&diskcertmanager.Config{
		CertFilePath:     config.ServingCertFile.CertFilePath,
		KeyFilePath:      config.ServingCertFile.KeyFilePath,
		FileSyncInterval: config.ServingCertFile.FileSyncInterval,
	}, nil, logger)
	if err != nil {
		return nil, err
	}
	go func() {
		certManager.WatchFileChanges(ctx)
	}()

	tlsConfig := certManager.GetTLSConfig()
	if err := applyTLSPolicy(tlsConfig, tlsPolicy); err != nil {
		return nil, err
	}

	tcpListener, err := net.ListenTCP("tcp", config.ServingCertFile.Addr)
	if err != nil {
		return nil, fmt.Errorf("failed to create listener using certificate from disk: %w", err)
	}

	return &tlsListener{TCPListener: tcpListener, conf: tlsConfig}, nil
}

// newWorkloadAPIListener returns a TLS listener serving the X509-SVID obtained
// from the Workload API. It blocks until the first X509-SVID is received or
// the context is canceled; the SVID is then kept up to date as it is rotated.
func newWorkloadAPIListener(ctx context.Context, logger logrus.FieldLogger, config *Config, tlsPolicy tlspolicy.Policy) (net.Listener, error) {
	workloadAPIAddr, err := config.getServingCertWorkloadAPIAddr()
	if err != nil {
		return nil, err
	}
	clientOption, err := util.GetWorkloadAPIClientOption(workloadAPIAddr)
	if err != nil {
		return nil, err
	}

	logger.WithField(telemetry.Address, workloadAPIAddr.String()).Info("Waiting for an X509-SVID from the Workload API")
	source, err := workloadapi.NewX509Source(ctx, workloadapi.WithClientOptions(clientOption, workloadapi.WithLogger(workloadAPILogger{log: logger})))
	if err != nil {
		return nil, fmt.Errorf("failed to obtain an X509-SVID from the Workload API: %w", err)
	}

	tlsConfig := tlsconfig.TLSServerConfig(source)
	if err := applyTLSPolicy(tlsConfig, tlsPolicy); err != nil {
		_ = source.Close()
		return nil, err
	}

	tcpListener, err := net.ListenTCP("tcp", config.servingCertWorkloadAPI().Addr)
	if err != nil {
		_ = source.Close()
		return nil, fmt.Errorf("failed to create listener using X509-SVID from the Workload API: %w", err)
	}

	return &workloadAPIListener{tlsListener: &tlsListener{TCPListener: tcpListener, conf: tlsConfig}, source: source}, nil
}

func newACMEListener(logger logrus.FieldLogger, config *Config, tlsPolicy tlspolicy.Policy) (net.Listener, error) {
	var cache autocert.Cache
	if config.ACME.CacheDir != "" {
		cache = autocert.DirCache(config.ACME.CacheDir)
	}

	m := autocert.Manager{
		Cache: cache,
		Client: &acme.Client{
			UserAgent:    "SPIRE OIDC Discovery Provider",
			DirectoryURL: config.ACME.DirectoryURL,
		},
		Email:      config.ACME.Email,
		HostPolicy: autocert.HostWhitelist(config.Domains...),
		Prompt: func(tosURL string) bool {
			logger.WithField("url", tosURL).Info("ACME Terms Of Service accepted")
			return config.ACME.ToSAccepted
		},
	}

	tlsConfig := m.TLSConfig()
	if err := applyTLSPolicy(tlsConfig, tlsPolicy); err != nil {
		return nil, err
	}

	tcpListener, err := net.ListenTCP("tcp", &net.TCPAddr{Port: 443})
	if err != nil {
		return nil, fmt.Errorf("failed to create an ACME listener: %w", err)
	}

	return &tlsListener{TCPListener: tcpListener, conf: tlsConfig}, nil
}

func applyTLSPolicy(tlsConfig *tls.Config, policy tlspolicy.Policy) error {
	tlsConfig.MinVersion = tls.VersionTLS12
	return tlspolicy.ApplyPolicy(tlsConfig, policy, tlspolicy.WithServerTLSConfig())
}

func logHandler(log logrus.FieldLogger, handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.WithFields(logrus.Fields{
			"remote-addr": r.RemoteAddr,
			"method":      r.Method,
			"url":         r.URL,
			"user-agent":  r.UserAgent(),
		}).Debug("Incoming request")
		handler.ServeHTTP(w, r)
	})
}

// This code was borrowed and modified from the
// golang.org/x/crypto/acme/autocert package. It wraps a normal TCP listener to
// set a reasonable keepalive on the TCP connection in the same vein as the
// net/http package.
type tlsListener struct {
	*net.TCPListener
	conf *tls.Config
}

func (ln *tlsListener) Accept() (net.Conn, error) {
	conn, err := ln.TCPListener.AcceptTCP()
	if err != nil {
		return nil, err
	}
	_ = conn.SetKeepAlive(true)
	_ = conn.SetKeepAlivePeriod(3 * time.Minute)
	return tls.Server(conn, ln.conf), nil
}

// workloadAPILogger adapts the provider logger to the go-spiffe logger so that
// Workload API errors (e.g. an unreachable socket) are reported while the
// provider waits for an X509-SVID instead of failing silently.
type workloadAPILogger struct {
	log logrus.FieldLogger
}

func (l workloadAPILogger) Debugf(format string, args ...any) {
	l.log.Debugf(format, args...)
}

func (l workloadAPILogger) Infof(format string, args ...any) {
	l.log.Infof(format, args...)
}

func (l workloadAPILogger) Warnf(format string, args ...any) {
	l.log.Warnf(format, args...)
}

func (l workloadAPILogger) Errorf(format string, args ...any) {
	l.log.Errorf(format, args...)
}

// workloadAPIListener is a tlsListener serving an X509-SVID obtained from the
// Workload API. Closing the listener also closes the Workload API source.
type workloadAPIListener struct {
	*tlsListener
	source *workloadapi.X509Source
}

func (ln *workloadAPIListener) Close() error {
	err := ln.tlsListener.Close()
	if sourceErr := ln.source.Close(); err == nil {
		err = sourceErr
	}
	return err
}
