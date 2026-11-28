package run

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"dario.cat/mergo"
	"github.com/google/go-cmp/cmp"
	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	"github.com/hashicorp/hcl/hcl/printer"
	"github.com/hashicorp/hcl/hcl/token"
	"github.com/mitchellh/cli"
	"github.com/sirupsen/logrus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/common/bundleutil"
	"github.com/spiffe/spire/pkg/common/catalog"
	common_cli "github.com/spiffe/spire/pkg/common/cli"
	"github.com/spiffe/spire/pkg/common/config"
	"github.com/spiffe/spire/pkg/common/diskcertmanager"
	"github.com/spiffe/spire/pkg/common/errorutil"
	"github.com/spiffe/spire/pkg/common/fflag"
	"github.com/spiffe/spire/pkg/common/health"
	"github.com/spiffe/spire/pkg/common/log"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/tlspolicy"
	"github.com/spiffe/spire/pkg/common/yamlconfig"
	"github.com/spiffe/spire/pkg/server"
	"github.com/spiffe/spire/pkg/server/authpolicy"
	bundleClient "github.com/spiffe/spire/pkg/server/bundle/client"
	"github.com/spiffe/spire/pkg/server/ca"
	"github.com/spiffe/spire/pkg/server/credtemplate"
	"github.com/spiffe/spire/pkg/server/endpoints/bundle"
	"github.com/spiffe/spire/pkg/server/plugin/keymanager"
)

const (
	commandName = "run"

	defaultConfigPath = "conf/server/server.conf"
	defaultLogLevel   = "INFO"
)

var defaultRateLimit = true

// Config contains all available configurables, arranged by section
type Config struct {
	Server             *serverConfig          `hcl:"server"        yaml:"server"`
	Plugins            ast.Node               `hcl:"plugins"       yaml:"-"`
	PluginsRaw         *yamlconfig.Raw        `hcl:"-" yaml:"plugins"`
	YAMLUnknownKeys    []string               `hcl:"-" yaml:"-"`
	ConfigFormat       catalog.ConfigFormat   `hcl:"-" yaml:"-"`
	Telemetry          telemetry.FileConfig   `hcl:"telemetry"     yaml:"telemetry"`
	HealthChecks       health.Config          `hcl:"health_checks" yaml:"health_checks"`
	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

type serverConfig struct {
	AdminIDs                     []string             `hcl:"admin_ids" yaml:"admin_ids"`
	AgentTTL                     string               `hcl:"agent_ttl" yaml:"agent_ttl"`
	AuditLogEnabled              bool                 `hcl:"audit_log_enabled" yaml:"audit_log_enabled"`
	AuditLogExcludeAgentSync     bool                 `hcl:"audit_log_exclude_agent_sync" yaml:"audit_log_exclude_agent_sync"`
	BindAddress                  string               `hcl:"bind_address" yaml:"bind_address"`
	BindPort                     int                  `hcl:"bind_port" yaml:"bind_port"`
	CAKeyType                    string               `hcl:"ca_key_type" yaml:"ca_key_type"`
	CASubject                    *caSubjectConfig     `hcl:"ca_subject" yaml:"ca_subject"`
	CATTL                        string               `hcl:"ca_ttl" yaml:"ca_ttl"`
	X509CAPreparationWindow      string               `hcl:"x509_ca_preparation_window" yaml:"x509_ca_preparation_window"`
	DataDir                      string               `hcl:"data_dir" yaml:"data_dir"`
	DefaultX509SVIDTTL           string               `hcl:"default_x509_svid_ttl" yaml:"default_x509_svid_ttl"`
	DefaultJWTSVIDTTL            string               `hcl:"default_jwt_svid_ttl" yaml:"default_jwt_svid_ttl"`
	Experimental                 experimentalConfig   `hcl:"experimental" yaml:"experimental"`
	Federation                   *federationConfig    `hcl:"federation" yaml:"federation"`
	DisableJWTSVIDs              bool                 `hcl:"disable_jwt_svids" yaml:"disable_jwt_svids"`
	JWTIssuer                    string               `hcl:"jwt_issuer" yaml:"jwt_issuer"`
	JWTKeyType                   string               `hcl:"jwt_key_type" yaml:"jwt_key_type"`
	LogFile                      string               `hcl:"log_file" yaml:"log_file"`
	LogFileRotation              *log.RotationConfig  `hcl:"log_file_rotation" yaml:"log_file_rotation"`
	LogLevel                     string               `hcl:"log_level" yaml:"log_level"`
	LogFormat                    string               `hcl:"log_format" yaml:"log_format"`
	LogSourceLocation            bool                 `hcl:"log_source_location" yaml:"log_source_location"`
	PruneAttestedNodesExpiredFor string               `hcl:"prune_attested_nodes_expired_for" yaml:"prune_attested_nodes_expired_for"`
	PruneAttestedNodesBatchSize  int                  `hcl:"prune_attested_nodes_batch_size" yaml:"prune_attested_nodes_batch_size"`
	PruneNonReattestableNodes    bool                 `hcl:"prune_tofu_nodes" yaml:"prune_tofu_nodes"`
	ProxyProtocolTrustedCIDRs    []string             `hcl:"proxy_protocol_trusted_cidrs" yaml:"proxy_protocol_trusted_cidrs"`
	RateLimit                    rateLimitConfig      `hcl:"ratelimit" yaml:"ratelimit"`
	SocketPath                   string               `hcl:"socket_path" yaml:"socket_path"`
	TrustDomain                  string               `hcl:"trust_domain" yaml:"trust_domain"`
	MaxAttestedNodeInfoStaleness *string              `hcl:"max_attested_node_info_staleness" yaml:"max_attested_node_info_staleness"`
	TLSConfig                    *tlspolicy.TLSConfig `hcl:"tls_config" yaml:"tls_config"`
	ConfigPath                   string               `yaml:"-"`
	ExpandEnv                    bool                 `yaml:"-"`

	// Undocumented configurables
	ProfilingEnabled bool     `hcl:"profiling_enabled" yaml:"profiling_enabled"`
	ProfilingPort    int      `hcl:"profiling_port"    yaml:"profiling_port"`
	ProfilingFreq    int      `hcl:"profiling_freq"    yaml:"profiling_freq"`
	ProfilingNames   []string `hcl:"profiling_names"   yaml:"profiling_names"`

	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

type experimentalConfig struct {
	EnableYAMLConfig           bool                        `hcl:"-" yaml:"enable_yaml_config"`
	AgentSpiffeIdAsSelector    bool                        `hcl:"agent_spiffe_id_as_selector" yaml:"agent_spiffe_id_as_selector"`
	AllowNonconformingAgentIDs bool                        `hcl:"allow_nonconforming_agent_ids" yaml:"allow_nonconforming_agent_ids"`
	AuthOpaPolicyEngine        *authpolicy.OpaEngineConfig `hcl:"auth_opa_policy_engine" yaml:"auth_opa_policy_engine"`
	CacheReloadInterval        string                      `hcl:"cache_reload_interval" yaml:"cache_reload_interval"`
	FullCacheReloadInterval    string                      `hcl:"full_cache_reload_interval" yaml:"full_cache_reload_interval"`
	EventsBasedCache           bool                        `hcl:"events_based_cache" yaml:"events_based_cache"`
	PruneEventsOlderThan       string                      `hcl:"prune_events_older_than" yaml:"prune_events_older_than"`
	EventTimeout               string                      `hcl:"event_timeout" yaml:"event_timeout"`
	SQLTransactionTimeout      string                      `hcl:"sql_transaction_timeout" yaml:"sql_transaction_timeout"`
	RequirePQKEM               bool                        `hcl:"require_pq_kem" yaml:"require_pq_kem"`
	EnableWITSVIDs             bool                        `hcl:"enable_wit_svids" yaml:"enable_wit_svids"`
	WITKeyType                 string                      `hcl:"wit_key_type" yaml:"wit_key_type"`
	WITIssuer                  string                      `hcl:"wit_issuer" yaml:"wit_issuer"`
	DefaultWITSVIDTTL          string                      `hcl:"default_wit_svid_ttl" yaml:"default_wit_svid_ttl"`

	Flags fflag.RawConfig `hcl:"feature_flags" yaml:"feature_flags"`

	NamedPipeName string `hcl:"named_pipe_name" yaml:"named_pipe_name"`

	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

type caSubjectConfig struct {
	Country            []string               `hcl:"country"       yaml:"country"`
	Organization       []string               `hcl:"organization"  yaml:"organization"`
	CommonName         string                 `hcl:"common_name"   yaml:"common_name"`
	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

type federationConfig struct {
	BundleEndpoint     *bundleEndpointConfig          `hcl:"bundle_endpoint" yaml:"bundle_endpoint"`
	FederatesWith      map[string]federatesWithConfig `hcl:"federates_with"  yaml:"federates_with"`
	UnusedKeyPositions map[string][]token.Pos         `hcl:",unusedKeyPositions" yaml:"-"`
}

type bundleEndpointConfig struct {
	Address     string `hcl:"address"      yaml:"address"`
	Port        int    `hcl:"port"         yaml:"port"`
	RefreshHint string `hcl:"refresh_hint" yaml:"refresh_hint"`

	ACME          *bundleEndpointACMEConfig    `hcl:"acme"    yaml:"acme"`
	Profile       ast.Node                     `hcl:"profile" yaml:"-"`
	ProfileConfig *bundleEndpointConfigProfile `hcl:"-" yaml:"profile"`

	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

type bundleEndpointConfigProfile struct {
	HTTPSSPIFFE        *bundleEndpointProfileHTTPSSPIFFEConfig `hcl:"https_spiffe" yaml:"https_spiffe"`
	HTTPSWeb           *bundleEndpointProfileHTTPSWebConfig    `hcl:"https_web"    yaml:"https_web"`
	UnusedKeyPositions map[string][]token.Pos                  `hcl:",unusedKeyPositions" yaml:"-"`
}

type bundleEndpointProfileHTTPSWebConfig struct {
	ACME            *bundleEndpointACMEConfig      `hcl:"acme"              yaml:"acme"`
	ServingCertFile *bundleEndpointServingCertFile `hcl:"serving_cert_file" yaml:"serving_cert_file"`
}

type bundleEndpointProfileHTTPSSPIFFEConfig struct{}

type bundleEndpointServingCertFile struct {
	CertFilePath        string        `hcl:"cert_file_path"     yaml:"cert_file_path"`
	KeyFilePath         string        `hcl:"key_file_path"      yaml:"key_file_path"`
	FileSyncInterval    time.Duration `hcl:"-"                  yaml:"-"`
	RawFileSyncInterval string        `hcl:"file_sync_interval" yaml:"file_sync_interval"`
}

type bundleEndpointACMEConfig struct {
	DirectoryURL       string                 `hcl:"directory_url" yaml:"directory_url"`
	DomainName         string                 `hcl:"domain_name"   yaml:"domain_name"`
	Email              string                 `hcl:"email"         yaml:"email"`
	ToSAccepted        bool                   `hcl:"tos_accepted"  yaml:"tos_accepted"`
	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

type federatesWithConfig struct {
	BundleEndpointURL           string                       `hcl:"bundle_endpoint_url"     yaml:"bundle_endpoint_url"`
	BundleEndpointProfile       ast.Node                     `hcl:"bundle_endpoint_profile" yaml:"-"`
	BundleEndpointProfileConfig *bundleEndpointProfileConfig `hcl:"-" yaml:"bundle_endpoint_profile"`
	BootstrapBundlePath         string                       `hcl:"bootstrap_bundle_path" yaml:"bootstrap_bundle_path"`
	BootstrapBundleFormat       string                       `hcl:"bootstrap_bundle_format" yaml:"bootstrap_bundle_format"`
	UnusedKeyPositions          map[string][]token.Pos       `hcl:",unusedKeyPositions" yaml:"-"`
}

type bundleEndpointProfileConfig struct {
	HTTPSSPIFFE        *httpsSPIFFEProfileConfig `hcl:"https_spiffe" yaml:"https_spiffe"`
	HTTPSWeb           *httpsWebProfileConfig    `hcl:"https_web"    yaml:"https_web"`
	UnusedKeyPositions map[string][]token.Pos    `hcl:",unusedKeyPositions" yaml:"-"`
}

type httpsSPIFFEProfileConfig struct {
	EndpointSPIFFEID   string                 `hcl:"endpoint_spiffe_id" yaml:"endpoint_spiffe_id"`
	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

type httpsWebProfileConfig struct{}

type rateLimitConfig struct {
	Attestation        *bool                  `hcl:"attestation" yaml:"attestation"`
	Signing            *bool                  `hcl:"signing"     yaml:"signing"`
	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

func NewRunCommand(ctx context.Context, logOptions []log.Option, allowUnknownConfig bool) cli.Command {
	return newRunCommand(ctx, common_cli.DefaultEnv, logOptions, allowUnknownConfig)
}

func newRunCommand(ctx context.Context, env *common_cli.Env, logOptions []log.Option, allowUnknownConfig bool) *Command {
	return &Command{
		ctx:                ctx,
		env:                env,
		logOptions:         logOptions,
		allowUnknownConfig: allowUnknownConfig,
	}
}

// Run Command struct
type Command struct {
	ctx                context.Context
	logOptions         []log.Option
	env                *common_cli.Env
	allowUnknownConfig bool
}

// Help prints the server cmd usage
func (cmd *Command) Help() string {
	return Help(commandName, cmd.env.Stderr)
}

// Help is a standalone function that prints a help message to writer.
// It is used by both the run and validate commands, so they can share flag usage messages.
func Help(name string, writer io.Writer) string {
	_, err := parseFlags(name, []string{"-h"}, writer)
	// Error is always present because -h is passed
	return err.Error()
}

func LoadConfig(name string, args []string, logOptions []log.Option, output io.Writer, allowUnknownConfig bool) (*server.Config, error) {
	return loadConfig(name, args, logOptions, output, allowUnknownConfig, false)
}

// LoadConfigForValidation loads the configuration without opening log_file, so
// that validating the config of a running server does not touch its log.
func LoadConfigForValidation(name string, args []string, logOptions []log.Option, output io.Writer) (*server.Config, error) {
	return loadConfig(name, args, logOptions, output, false, true)
}

func loadConfig(name string, args []string, logOptions []log.Option, output io.Writer, allowUnknownConfig, skipLogFile bool) (*server.Config, error) {
	// First parse the CLI flags so we can get the config
	// file path, if set
	cliInput, err := parseFlags(name, args, output)
	if err != nil {
		return nil, err
	}

	// Load and parse the config file using either the default
	// path or CLI-specified value
	fileInput, err := ParseFile(cliInput.ConfigPath, cliInput.ExpandEnv)
	if err != nil {
		return nil, err
	}

	input, err := mergeInput(fileInput, cliInput)
	if err != nil {
		return nil, err
	}

	err = fflag.Load(input.Server.Experimental.Flags)
	if err != nil {
		return nil, fmt.Errorf("error loading feature flags: %w", err)
	}

	return newServerConfig(input, logOptions, allowUnknownConfig, skipLogFile)
}

// Run the SPIFFE Server
func (cmd *Command) Run(args []string) int {
	c, err := LoadConfig(commandName, args, cmd.logOptions, cmd.env.Stderr, cmd.allowUnknownConfig)
	if err != nil {
		_, _ = fmt.Fprintln(cmd.env.Stderr, err)
		return 1
	}

	// Set umask before starting up the server
	common_cli.SetUmask(c.Log)

	s := server.New(*c)

	ctx := cmd.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	err = s.Run(ctx)
	if err != nil && !errorutil.IsCanceled(err) {
		c.Log.WithError(err).Error("Server crashed")
		return 1
	}

	c.Log.Info("Server stopped gracefully")
	return 0
}

// Synopsis of the command
func (*Command) Synopsis() string {
	return "Runs the server"
}

func ParseFile(path string, expandEnv bool) (*Config, error) {
	c := &Config{}

	if path == "" {
		path = defaultConfigPath
	}

	// Return a friendly error if the file is missing
	byteData, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		absPath, err := filepath.Abs(path)
		if err != nil {
			msg := "could not determine CWD; config file not found at %s: use -config"
			return nil, fmt.Errorf(msg, path)
		}

		msg := "could not find config file %s: please use the -config flag"
		return nil, fmt.Errorf(msg, absPath)
	}
	if err != nil {
		return nil, fmt.Errorf("unable to read configuration at %q: %w", path, err)
	}
	data := string(byteData)

	// If envTemplate flag is passed, substitute $VARIABLES in configuration file
	if expandEnv {
		data = config.ExpandEnv(data)
	}

	if catalog.ConfigFormatFromPath(path) == catalog.ConfigFormatYAML {
		unknownKeys, err := yamlconfig.DecodeLenient(data, c)
		if err != nil {
			return nil, fmt.Errorf("unable to decode configuration at %q: %w", path, err)
		}
		c.YAMLUnknownKeys = unknownKeys
		c.ConfigFormat = catalog.ConfigFormatYAML
		return c, nil
	}

	if err := hcl.Decode(&c, data); err != nil {
		return nil, fmt.Errorf("unable to decode configuration at %q: %w", path, err)
	}

	return c, nil
}

func parseFlags(name string, args []string, output io.Writer) (*serverConfig, error) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(output)
	c := &serverConfig{}

	flags.StringVar(&c.BindAddress, "bindAddress", "", "IP address or DNS name of the SPIRE server")
	flags.IntVar(&c.BindPort, "serverPort", 0, "Port number of the SPIRE server")
	flags.StringVar(&c.ConfigPath, "config", "", "Path to a SPIRE config file")
	flags.StringVar(&c.DataDir, "dataDir", "", "Directory to store runtime data to")
	flags.StringVar(&c.LogFile, "logFile", "", "File to write logs to")
	flags.StringVar(&c.LogFormat, "logFormat", "", "'text' or 'json'")
	flags.BoolVar(&c.LogSourceLocation, "logSourceLocation", false, "Include source file, line number and function name in log lines")
	flags.StringVar(&c.LogLevel, "logLevel", "", "'debug', 'info', 'warn', or 'error'")
	flags.StringVar(&c.TrustDomain, "trustDomain", "", "The trust domain that this server belongs to")
	flags.BoolVar(&c.ExpandEnv, "expandEnv", false, "Expand environment variables in SPIRE config file")
	c.addOSFlags(flags)

	err := flags.Parse(args)
	if err != nil {
		return c, err
	}

	return c, nil
}

func mergeInput(fileInput *Config, cliInput *serverConfig) (*Config, error) {
	c := &Config{Server: &serverConfig{}}

	// Highest precedence first
	err := mergo.Merge(c.Server, cliInput)
	if err != nil {
		return nil, err
	}

	err = mergo.Merge(c, fileInput)
	if err != nil {
		return nil, err
	}

	err = mergo.Merge(c, defaultConfig())
	if err != nil {
		return nil, err
	}

	return c, nil
}

func NewServerConfig(c *Config, logOptions []log.Option, allowUnknownConfig bool) (*server.Config, error) {
	return newServerConfig(c, logOptions, allowUnknownConfig, false)
}

func newServerConfig(c *Config, logOptions []log.Option, allowUnknownConfig, skipLogFile bool) (*server.Config, error) {
	sc := &server.Config{}

	if err := validateConfig(c); err != nil {
		return nil, err
	}

	logOptions = append(logOptions,
		log.WithLevel(c.Server.LogLevel),
		log.WithFormat(c.Server.LogFormat),
	)
	if c.Server.LogSourceLocation {
		logOptions = append(logOptions, log.WithSourceLocation())
	}
	var reopenableFile log.ReopenableWriteCloser
	if c.Server.LogFile != "" && !skipLogFile {
		var err error
		reopenableFile, err = log.NewOutputFile(c.Server.LogFile, c.Server.LogFileRotation)
		if err != nil {
			return nil, err
		}
		logOptions = append(logOptions, log.WithReopenableOutputFile(reopenableFile))
	}

	logger, err := log.NewLogger(logOptions...)
	if err != nil {
		return nil, fmt.Errorf("could not start logger: %w", err)
	}
	sc.Log = logger

	if reopenableFile != nil {
		sc.LogReopener = log.ReopenOnSignal(logger, reopenableFile)
	}

	bindAddress, err := net.ResolveTCPAddr("tcp", net.JoinHostPort(strings.Trim(c.Server.BindAddress, "[]"), strconv.Itoa(c.Server.BindPort)))
	if err != nil {
		return nil, fmt.Errorf(`could not resolve bind address "%s:%d": %w`, c.Server.BindAddress, c.Server.BindPort, err)
	}
	sc.BindAddress = bindAddress
	c.Server.setDefaultsIfNeeded()

	addr, err := c.Server.getAddr()
	if err != nil {
		return nil, err
	}
	sc.BindLocalAddress = addr

	sc.DataDir = c.Server.DataDir
	sc.AuditLogEnabled = c.Server.AuditLogEnabled
	sc.AuditLogExcludeAgentSync = c.Server.AuditLogExcludeAgentSync
	sc.ProxyProtocolTrustedCIDRs = c.Server.ProxyProtocolTrustedCIDRs

	td, err := spiffeid.TrustDomainFromString(c.Server.TrustDomain)
	if err != nil {
		return nil, fmt.Errorf("could not parse trust_domain %q: %w", c.Server.TrustDomain, err)
	}
	common_cli.WarnOnLongTrustDomainName(td, logger)
	sc.TrustDomain = td

	if c.Server.RateLimit.Attestation == nil {
		c.Server.RateLimit.Attestation = &defaultRateLimit
	}
	sc.RateLimit.Attestation = *c.Server.RateLimit.Attestation

	if c.Server.RateLimit.Signing == nil {
		c.Server.RateLimit.Signing = &defaultRateLimit
	}
	sc.RateLimit.Signing = *c.Server.RateLimit.Signing

	if c.Server.Federation != nil {
		if c.Server.Federation.BundleEndpoint != nil {
			sc.Federation.BundleEndpoint = &bundle.EndpointConfig{
				Address: &net.TCPAddr{
					IP:   net.ParseIP(c.Server.Federation.BundleEndpoint.Address),
					Port: c.Server.Federation.BundleEndpoint.Port,
				},
			}

			if c.Server.Federation.BundleEndpoint.RefreshHint != "" {
				refreshHint, err := time.ParseDuration(c.Server.Federation.BundleEndpoint.RefreshHint)
				if err != nil {
					return nil, fmt.Errorf("could not parse refresh_hint %q: %w", c.Server.Federation.BundleEndpoint.RefreshHint, err)
				}

				if refreshHint >= 24*time.Hour {
					sc.Log.Warn("Bundle endpoint refresh hint set to a high value. To cover " +
						"the case of unscheduled trust bundle updates, it's recommended to " +
						"have a smaller value, e.g. 5m")
				}

				if refreshHint < bundleutil.MinimumRefreshHint {
					sc.Log.Warn("Bundle endpoint refresh hint set too low. SPIRE will not " +
						"refresh more often than 1 minute")
				}

				sc.Federation.BundleEndpoint.RefreshHint = refreshHint
			} else {
				refreshHint := 5 * time.Minute
				sc.Federation.BundleEndpoint.RefreshHint = refreshHint
			}

			if c.Server.Federation.BundleEndpoint != nil {
				err := setBundleEndpointConfigProfile(c.Server.Federation.BundleEndpoint, sc.DataDir, sc.Log, &sc.Federation)
				if err != nil {
					return nil, err
				}
			}
		}

		federatesWith := map[spiffeid.TrustDomain]bundleClient.TrustDomainConfig{}

		for trustDomain, config := range c.Server.Federation.FederatesWith {
			td, err := spiffeid.TrustDomainFromString(trustDomain)
			if err != nil {
				return nil, err
			}

			var trustDomainConfig *bundleClient.TrustDomainConfig
			switch {
			case config.BundleEndpointProfile != nil:
				trustDomainConfig, err = parseBundleEndpointProfile(config)
			case config.BundleEndpointProfileConfig != nil:
				trustDomainConfig, err = parseBundleEndpointProfileFromConfig(config)
			default:
				return nil, fmt.Errorf("federation configuration for trust domain %q: missing bundle endpoint configuration", trustDomain)
			}
			if err != nil {
				return nil, fmt.Errorf("error parsing federation relationship for trust domain %q: %w", trustDomain, err)
			}
			if err := validateFederatesWithBootstrap(td, trustDomainConfig); err != nil {
				return nil, fmt.Errorf("error parsing federation relationship for trust domain %q: %w", trustDomain, err)
			}
			federatesWith[td] = *trustDomainConfig
		}
		sc.Federation.FederatesWith = federatesWith
	}

	sc.ProfilingEnabled = c.Server.ProfilingEnabled
	sc.ProfilingPort = c.Server.ProfilingPort
	sc.ProfilingFreq = c.Server.ProfilingFreq
	sc.ProfilingNames = c.Server.ProfilingNames

	tlsPolicyLogger := log.NewHCLogAdapter(logger, "tlspolicy")

	sc.TLSPolicy, err = tlspolicy.NewPolicy(c.Server.Experimental.RequirePQKEM, c.Server.TLSConfig, tlsPolicyLogger)
	if err != nil {
		return nil, fmt.Errorf("unable to parse configured TLS configuration: %w", err)
	}

	tlspolicy.LogPolicy(sc.TLSPolicy, tlsPolicyLogger)

	if c.Server.MaxAttestedNodeInfoStaleness != nil {
		maxAttestedNodeInfoStaleness, err := time.ParseDuration(*c.Server.MaxAttestedNodeInfoStaleness)
		if err != nil {
			return nil, fmt.Errorf("could not parse max attested node staleness %q: %w", *c.Server.MaxAttestedNodeInfoStaleness, err)
		}

		sc.MaxAttestedNodeInfoStaleness = maxAttestedNodeInfoStaleness
	}

	for _, adminID := range c.Server.AdminIDs {
		id, err := spiffeid.FromString(adminID)
		if err != nil {
			return nil, fmt.Errorf("could not parse admin ID %q: %w", adminID, err)
		}
		sc.AdminIDs = append(sc.AdminIDs, id)
	}

	if c.Server.AgentTTL != "" {
		ttl, err := time.ParseDuration(c.Server.AgentTTL)
		if err != nil {
			return nil, fmt.Errorf("could not parse agent ttl %q: %w", c.Server.AgentTTL, err)
		}
		sc.AgentTTL = ttl
	}

	switch {
	case c.Server.DefaultX509SVIDTTL != "":
		ttl, err := time.ParseDuration(c.Server.DefaultX509SVIDTTL)
		if err != nil {
			return nil, fmt.Errorf("could not parse default X509 SVID ttl %q: %w", c.Server.DefaultX509SVIDTTL, err)
		}
		sc.X509SVIDTTL = ttl
	default:
		// If neither new nor deprecated config value is set, then use hard-coded default TTL
		// Note, due to back-compat issues we cannot set this default inside defaultConfig() function
		sc.X509SVIDTTL = credtemplate.DefaultX509SVIDTTL
	}

	if c.Server.DefaultJWTSVIDTTL != "" {
		ttl, err := time.ParseDuration(c.Server.DefaultJWTSVIDTTL)
		if err != nil {
			return nil, fmt.Errorf("could not parse default JWT SVID ttl %q: %w", c.Server.DefaultJWTSVIDTTL, err)
		}
		sc.JWTSVIDTTL = ttl
	} else {
		// If not set using new field then use hard-coded default TTL
		// Note, due to back-compat issues we cannot set this default inside defaultConfig() function
		sc.JWTSVIDTTL = credtemplate.DefaultJWTSVIDTTL
	}

	if c.Server.Experimental.DefaultWITSVIDTTL != "" {
		ttl, err := time.ParseDuration(c.Server.Experimental.DefaultWITSVIDTTL)
		if err != nil {
			return nil, fmt.Errorf("could not parse default WIT SVID ttl %q: %w", c.Server.Experimental.DefaultWITSVIDTTL, err)
		}
		sc.WITSVIDTTL = ttl
	} else {
		sc.WITSVIDTTL = credtemplate.DefaultWITSVIDTTL
	}

	if c.Server.CATTL != "" {
		ttl, err := time.ParseDuration(c.Server.CATTL)
		if err != nil {
			return nil, fmt.Errorf("could not parse default CA ttl %q: %w", c.Server.CATTL, err)
		}
		sc.CATTL = ttl
	}

	if value := c.Server.X509CAPreparationWindow; value != "" {
		window, err := time.ParseDuration(value)
		if err != nil {
			return nil, fmt.Errorf("could not parse x509_ca_preparation_window %q: %w", value, err)
		}
		if window <= 0 || window >= sc.CATTL {
			return nil, fmt.Errorf("x509_ca_preparation_window must be greater than zero and less than ca_ttl (%s)", sc.CATTL)
		}
		sc.X509CAPreparationWindow = window
	}

	sc.Experimental.AgentSpiffeIdAsSelector = c.Server.Experimental.AgentSpiffeIdAsSelector
	sc.Experimental.AllowNonconformingAgentIDs = c.Server.Experimental.AllowNonconformingAgentIDs

	// If the configured TTLs can lead to surprises, then do our best to log an
	// accurate message and guide the user to resolution
	type ttlCheck struct {
		name string
		ttl  time.Duration
	}
	ttlChecks := []ttlCheck{
		{
			name: "default_x509_svid_ttl",
			ttl:  sc.X509SVIDTTL,
		},
		{
			name: "default_jwt_svid_ttl",
			ttl:  sc.JWTSVIDTTL,
		},
		{
			name: "default_wit_svid_ttl",
			ttl:  sc.WITSVIDTTL,
		},
	}
	if sc.AgentTTL != 0 {
		ttlChecks = append(ttlChecks, ttlCheck{
			name: "agent_ttl",
			ttl:  sc.AgentTTL,
		})
	}

	for _, ttlCheck := range ttlChecks {
		if !hasCompatibleTTL(sc.CATTL, ttlCheck.ttl) {
			var message string

			switch {
			case ttlCheck.ttl < ca.MaxSVIDTTL():
				// TTL is smaller than our cap, but the CA TTL
				// is not large enough to accommodate it
				message = fmt.Sprintf("%s is too high for the configured "+
					"ca_ttl value. SVIDs with shorter lifetimes may "+
					"be issued. Please set %s to %v or less, or the ca_ttl "+
					"to %v or more, to guarantee the full %s lifetime "+
					"when CA rotations are scheduled.",
					ttlCheck.name, ttlCheck.name, printMaxSVIDTTL(sc.CATTL), printMinCATTL(ttlCheck.ttl), ttlCheck.name,
				)
			case sc.CATTL < ca.MinCATTLForSVIDTTL(ca.MaxSVIDTTL()):
				// TTL is larger than our cap, it needs to be
				// decreased no matter what. Additionally, the CA TTL is
				// too small to accommodate the maximum SVID TTL.
				message = fmt.Sprintf("%s is too high and "+
					"the ca_ttl is too low. SVIDs with shorter lifetimes "+
					"may be issued. Please set %s to %v or less, and the "+
					"ca_ttl to %v or more, to guarantee the full %s "+
					"lifetime when CA rotations are scheduled.",
					ttlCheck.name, ttlCheck.name, printDuration(ca.MaxSVIDTTL()), printMinCATTL(ca.MaxSVIDTTL()), ttlCheck.name,
				)
			default:
				// TTL is larger than our cap and needs to be
				// decreased.
				message = fmt.Sprintf("%s is too high. SVIDs with shorter "+
					"lifetimes may be issued. Please set %s to %v or less "+
					"to guarantee the full %s lifetime when CA rotations "+
					"are scheduled.",
					ttlCheck.name, ttlCheck.name, printMaxSVIDTTL(sc.CATTL), ttlCheck.name,
				)
			}
			sc.Log.WithFields(logrus.Fields{
				telemetry.Alert:        true,
				telemetry.AlertType:    telemetry.ShortenedLifetimeAlertType,
				telemetry.TTLName:      ttlCheck.name,
				telemetry.RequestedTTL: ttlCheck.ttl.Seconds(),
				telemetry.MaxTTL:       ca.MaxSVIDTTLForCATTL(sc.CATTL).Seconds(),
				telemetry.CATTL:        sc.CATTL.Seconds(),
			}).Warn(message)
		}
	}

	if c.Server.CAKeyType != "" {
		keyType, err := keymanager.KeyTypeFromString(c.Server.CAKeyType)
		if err != nil {
			return nil, fmt.Errorf("error parsing ca_key_type: %w", err)
		}
		sc.CAKeyType = keyType
		sc.JWTKeyType = keyType
		sc.WITKeyType = keyType
	} else {
		sc.CAKeyType = keymanager.ECP256
		sc.JWTKeyType = keymanager.ECP256
		sc.WITKeyType = keymanager.ECP256
	}

	if c.Server.JWTKeyType != "" {
		sc.JWTKeyType, err = keymanager.KeyTypeFromString(c.Server.JWTKeyType)
		if err != nil {
			return nil, fmt.Errorf("error parsing jwt_key_type: %w", err)
		}
	}

	if c.Server.Experimental.WITKeyType != "" {
		sc.WITKeyType, err = keymanager.KeyTypeFromString(c.Server.Experimental.WITKeyType)
		if err != nil {
			return nil, fmt.Errorf("error parsing wit_key_type: %w", err)
		}
	}

	sc.JWTIssuer = c.Server.JWTIssuer
	sc.WITIssuer = c.Server.Experimental.WITIssuer

	if subject := c.Server.CASubject; subject != nil {
		sc.CASubject = pkix.Name{
			Organization: subject.Organization,
			Country:      subject.Country,
			CommonName:   subject.CommonName,
		}
		if isPKIXNameEmpty(sc.CASubject) {
			sc.Log.Warn("ca_subject configurable is set but empty; the default will be used")
		}
	}
	// RFC3280(4.1.2.4) requires the issuer DN be set.
	if isPKIXNameEmpty(sc.CASubject) {
		sc.CASubject = credtemplate.DefaultX509CASubject()
	}

	var pluginConfigs catalog.PluginConfigs
	if c.ConfigFormat == catalog.ConfigFormatYAML {
		sc.Log.Warn("YAML configuration support is experimental and may change in future versions")
		pluginConfigs, err = catalog.PluginConfigsFromYAML(c.PluginsRaw)
	} else {
		pluginConfigs, err = catalog.PluginConfigsFromHCLNode(c.Plugins)
	}
	if err != nil {
		return nil, err
	}
	sc.PluginConfigs = pluginConfigs
	sc.Telemetry = c.Telemetry
	if err := c.HealthChecks.ParseCheckInterval(); err != nil {
		return nil, err
	}
	if err := c.HealthChecks.Validate(); err != nil {
		return nil, err
	}
	sc.HealthChecks = c.HealthChecks

	if c.Server.PruneAttestedNodesExpiredFor != "" {
		expiredFor, err := time.ParseDuration(c.Server.PruneAttestedNodesExpiredFor)
		if err != nil {
			return nil, fmt.Errorf("could not parse prune_attested_nodes_expired_for: %w", err)
		}
		sc.PruneAttestedNodesExpiredFor = expiredFor
		if c.Server.PruneNonReattestableNodes {
			sc.PruneNonReattestableNodes = c.Server.PruneNonReattestableNodes
		}

		sc.PruneAttestedNodesBatchSize = c.Server.PruneAttestedNodesBatchSize
	}

	if c.Server.DisableJWTSVIDs {
		sc.Log.Info("JWT-SVID profile is disabled")
	}
	sc.DisableJWTSVIDs = c.Server.DisableJWTSVIDs

	sc.DisableWITSVIDs = !c.Server.Experimental.EnableWITSVIDs

	if !allowUnknownConfig {
		if err := checkForUnknownConfig(c, sc.Log); err != nil {
			return nil, err
		}
	}

	if cmp.Diff(experimentalConfig{}, c.Server.Experimental) != "" {
		sc.Log.Warn("Experimental features have been enabled. Please see doc/upgrading.md for upgrade and compatibility considerations for experimental features.")
	}

	if c.Server.Experimental.CacheReloadInterval != "" {
		interval, err := time.ParseDuration(c.Server.Experimental.CacheReloadInterval)
		if err != nil {
			return nil, fmt.Errorf("could not parse cache reload interval: %w", err)
		}
		sc.CacheReloadInterval = interval
	}

	if c.Server.Experimental.FullCacheReloadInterval != "" {
		interval, err := time.ParseDuration(c.Server.Experimental.FullCacheReloadInterval)
		if err != nil {
			return nil, fmt.Errorf("could not parse full cache reload interval: %w", err)
		}
		sc.FullCacheReloadInterval = interval
	}

	if c.Server.Experimental.PruneEventsOlderThan != "" {
		interval, err := time.ParseDuration(c.Server.Experimental.PruneEventsOlderThan)
		if err != nil {
			return nil, fmt.Errorf("could not parse prune events interval: %w", err)
		}
		sc.PruneEventsOlderThan = interval
	}

	if c.Server.Experimental.SQLTransactionTimeout != "" {
		sc.Log.WithFields(logrus.Fields{
			telemetry.Alert:     true,
			telemetry.AlertType: telemetry.DeprecatedConfigAlertType,
		}).Warn("experimental.sql_transaction_timeout is deprecated, use experimental.event_timeout instead")
		interval, err := time.ParseDuration(c.Server.Experimental.SQLTransactionTimeout)
		if err != nil {
			return nil, fmt.Errorf("could not parse SQL transaction timeout interval: %w", err)
		}
		sc.EventTimeout = interval
	}

	if c.Server.Experimental.EventTimeout != "" {
		interval, err := time.ParseDuration(c.Server.Experimental.EventTimeout)
		if err != nil {
			return nil, fmt.Errorf("could not parse event timeout interval: %w", err)
		}
		sc.EventTimeout = interval
	}

	if c.Server.Experimental.EventsBasedCache {
		sc.Log.Info("Using events based cache")
	}

	sc.EventsBasedCache = c.Server.Experimental.EventsBasedCache
	sc.AuthOpaPolicyEngineConfig = c.Server.Experimental.AuthOpaPolicyEngine

	for _, f := range c.Server.Experimental.Flags {
		sc.Log.Warnf("Developer feature flag %q has been enabled", f)
	}

	return sc, nil
}

func setBundleEndpointConfigProfile(config *bundleEndpointConfig, dataDir string, log logrus.FieldLogger, federationConfig *server.FederationConfig) error {
	hasProfile := config.Profile != nil || config.ProfileConfig != nil
	switch {
	case config.ACME != nil && hasProfile:
		return errors.New("either bundle endpoint 'acme' or 'profile' can be set, but not both")

	case config.ACME != nil:
		log.WithFields(logrus.Fields{
			telemetry.Alert:     true,
			telemetry.AlertType: telemetry.DeprecatedConfigAlertType,
		}).Warn("ACME configuration within the bundle_endpoint is deprecated. Please use ACME configuration as part of the https_web profile instead.")
		federationConfig.BundleEndpoint.ACME = configToACMEConfig(config.ACME, dataDir)
		return nil

	case !hasProfile:
		log.WithFields(logrus.Fields{
			telemetry.Alert:     true,
			telemetry.AlertType: telemetry.DeprecatedConfigAlertType,
		}).Warn("Bundle endpoint is configured but has no profile set, using https_spiffe as default; please configure a profile explicitly. This will be fatal in a future release.")
		return nil
	}

	profileConfig := config.ProfileConfig
	if profileConfig == nil {
		configString, err := parseBundleEndpointProfileASTNode(config.Profile)
		if err != nil {
			return err
		}

		profileConfig = new(bundleEndpointConfigProfile)
		if err := hcl.Decode(profileConfig, configString); err != nil {
			return fmt.Errorf("failed to decode configuration: %w", err)
		}
	} else if profileConfig.HTTPSWeb != nil && profileConfig.HTTPSSPIFFE != nil {
		return errors.New("exactly one bundle endpoint profile is expected")
	}

	var err error
	switch {
	case profileConfig.HTTPSWeb != nil:
		switch {
		case profileConfig.HTTPSWeb.ACME != nil:
			federationConfig.BundleEndpoint.ACME = configToACMEConfig(profileConfig.HTTPSWeb.ACME, dataDir)
			return nil
		case profileConfig.HTTPSWeb.ServingCertFile != nil:
			federationConfig.BundleEndpoint.DiskCertManager, err = configToDiskCertManager(profileConfig.HTTPSWeb.ServingCertFile, log)
			return err
		default:
			return errors.New("malformed https_web profile configuration: 'acme' or 'serving_cert_file' is required")
		}

	// For now ignore SPIFFE configuration
	case profileConfig.HTTPSSPIFFE != nil:
		return nil

	default:
		return errors.New(`unknown bundle endpoint profile configured; current supported profiles are "https_spiffe" and 'https_web"`)
	}
}

func configToACMEConfig(acme *bundleEndpointACMEConfig, dataDir string) *bundle.ACMEConfig {
	return &bundle.ACMEConfig{
		DirectoryURL: acme.DirectoryURL,
		DomainName:   acme.DomainName,
		CacheDir:     filepath.Join(dataDir, "bundle-acme"),
		Email:        acme.Email,
		ToSAccepted:  acme.ToSAccepted,
	}
}

func configToDiskCertManager(serviceCertFile *bundleEndpointServingCertFile, log logrus.FieldLogger) (*diskcertmanager.DiskCertManager, error) {
	// file_sync_interval is optional. When it is not set, the default below applies.
	if serviceCertFile.RawFileSyncInterval != "" {
		fileSyncInterval, err := time.ParseDuration(serviceCertFile.RawFileSyncInterval)
		if err != nil {
			return nil, err
		}
		serviceCertFile.FileSyncInterval = fileSyncInterval
	}

	if serviceCertFile.FileSyncInterval == time.Duration(0) {
		serviceCertFile.FileSyncInterval = time.Hour
	}

	return diskcertmanager.New(
		&diskcertmanager.Config{
			CertFilePath:     serviceCertFile.CertFilePath,
			KeyFilePath:      serviceCertFile.KeyFilePath,
			FileSyncInterval: serviceCertFile.FileSyncInterval,
		},
		nil,
		log,
	)
}

func parseBundleEndpointProfileFromConfig(config federatesWithConfig) (*bundleClient.TrustDomainConfig, error) {
	profileConfig := config.BundleEndpointProfileConfig
	if profileConfig.HTTPSWeb != nil && profileConfig.HTTPSSPIFFE != nil {
		return nil, errors.New("exactly one bundle endpoint profile is expected")
	}
	return trustDomainConfigFromProfile(config, profileConfig)
}

func parseBundleEndpointProfile(config federatesWithConfig) (trustDomainConfig *bundleClient.TrustDomainConfig, err error) {
	configString, err := parseBundleEndpointProfileASTNode(config.BundleEndpointProfile)
	if err != nil {
		return nil, err
	}

	profileConfig := new(bundleEndpointProfileConfig)
	if err := hcl.Decode(profileConfig, configString); err != nil {
		return nil, fmt.Errorf("failed to decode configuration: %w", err)
	}
	return trustDomainConfigFromProfile(config, profileConfig)
}

func trustDomainConfigFromProfile(config federatesWithConfig, profileConfig *bundleEndpointProfileConfig) (*bundleClient.TrustDomainConfig, error) {
	var endpointProfile bundleClient.EndpointProfileInfo
	switch {
	case profileConfig.HTTPSWeb != nil:
		endpointProfile = bundleClient.HTTPSWebProfile{}
	case profileConfig.HTTPSSPIFFE != nil:
		spiffeID, err := spiffeid.FromString(profileConfig.HTTPSSPIFFE.EndpointSPIFFEID)
		if err != nil {
			return nil, fmt.Errorf("could not get endpoint SPIFFE ID: %w", err)
		}
		endpointProfile = bundleClient.HTTPSSPIFFEProfile{EndpointSPIFFEID: spiffeID}
	default:
		return nil, errors.New(`no bundle endpoint profile defined; current supported profiles are "https_spiffe" and 'https_web"`)
	}

	format := strings.ToLower(strings.TrimSpace(config.BootstrapBundleFormat))
	if config.BootstrapBundlePath != "" && format == "" {
		format = bundleClient.BootstrapBundleFormatPEM
	}

	return &bundleClient.TrustDomainConfig{
		EndpointURL:           config.BundleEndpointURL,
		EndpointProfile:       endpointProfile,
		BootstrapBundlePath:   config.BootstrapBundlePath,
		BootstrapBundleFormat: format,
	}, nil
}

func validateFederatesWithBootstrap(td spiffeid.TrustDomain, cfg *bundleClient.TrustDomainConfig) error {
	if cfg.BootstrapBundleFormat != "" && cfg.BootstrapBundlePath == "" {
		return errors.New("bootstrap_bundle_format is set but bootstrap_bundle_path is empty")
	}
	if cfg.BootstrapBundlePath == "" {
		return nil
	}

	switch cfg.BootstrapBundleFormat {
	case bundleClient.BootstrapBundleFormatPEM, bundleClient.BootstrapBundleFormatSPIFFE:
	default:
		return fmt.Errorf("bootstrap_bundle_format must be %q or %q", bundleClient.BootstrapBundleFormatPEM, bundleClient.BootstrapBundleFormatSPIFFE)
	}

	spiffeProfile, ok := cfg.EndpointProfile.(bundleClient.HTTPSSPIFFEProfile)
	if !ok {
		return errors.New("bootstrap_bundle_path is only supported with the https_spiffe bundle endpoint profile")
	}
	if spiffeProfile.EndpointSPIFFEID.TrustDomain() != td {
		return errors.New("bootstrap_bundle_path is only supported when the endpoint SPIFFE ID is in the federated trust domain")
	}
	return nil
}

func parseBundleEndpointProfileASTNode(node ast.Node) (string, error) {
	// First check the number of bundle endpoint profiles in the config
	objectList, ok := node.(*ast.ObjectList)
	if !ok {
		return "", errors.New("malformed configuration")
	}
	if len(objectList.Items) != 1 {
		return "", errors.New("exactly one bundle endpoint profile is expected")
	}

	var data bytes.Buffer
	if err := printer.DefaultConfig.Fprint(&data, node); err != nil {
		return "", err
	}
	return data.String(), nil
}

func validateConfig(c *Config) error {
	if c.Server == nil {
		return errors.New("server section must be configured")
	}

	if c.ConfigFormat == catalog.ConfigFormatYAML && !c.Server.Experimental.EnableYAMLConfig {
		return errors.New("YAML configuration is experimental: set experimental.enable_yaml_config to true to use it")
	}

	if c.Server.BindAddress == "" || c.Server.BindPort == 0 {
		return errors.New("bind_address and bind_port must be configured")
	}

	if c.Server.TrustDomain == "" {
		return errors.New("trust_domain must be configured")
	}

	if c.Server.DataDir == "" {
		return errors.New("data_dir must be configured")
	}

	if c.Plugins == nil && c.PluginsRaw == nil {
		return errors.New("plugins section must be configured")
	}

	if c.Server.LogFileRotation != nil {
		if c.Server.LogFile == "" {
			return errors.New("log_file must be configured to use log_file_rotation")
		}
		if err := c.Server.LogFileRotation.Validate(); err != nil {
			return fmt.Errorf("invalid log_file_rotation configuration: %w", err)
		}
	}

	if c.Server.Federation != nil {
		if c.Server.Federation.BundleEndpoint != nil &&
			c.Server.Federation.BundleEndpoint.ACME != nil {
			acme := c.Server.Federation.BundleEndpoint.ACME

			if acme.DomainName == "" {
				return errors.New("federation.bundle_endpoint.acme.domain_name must be configured")
			}

			if acme.Email == "" {
				return errors.New("federation.bundle_endpoint.acme.email must be configured")
			}
		}

		for td, tdConfig := range c.Server.Federation.FederatesWith {
			switch {
			case tdConfig.BundleEndpointURL == "":
				return fmt.Errorf("federation.federates_with[\"%s\"].bundle_endpoint_url must be configured", td)
			case !strings.HasPrefix(strings.ToLower(tdConfig.BundleEndpointURL), "https://"):
				return fmt.Errorf("federation.federates_with[\"%s\"].bundle_endpoint_url must use the HTTPS protocol; URL found: %q", td, tdConfig.BundleEndpointURL)
			}
		}
	}

	if c.Server.Experimental.EventTimeout != "" && c.Server.Experimental.SQLTransactionTimeout != "" {
		return errors.New("both experimental sql_transaction_timeout and event_timeout set, only set event_timeout")
	}

	for _, cidr := range c.Server.ProxyProtocolTrustedCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("invalid proxy_protocol_trusted_cidrs value %q: %w", cidr, err)
		}
	}

	return c.validateOS()
}

func checkForUnknownConfig(c *Config, l logrus.FieldLogger) (err error) {
	detectedUnknown := func(section string, keyPositions map[string][]token.Pos) {
		var keys []string
		for k := range keyPositions {
			keys = append(keys, k)
		}

		sort.Strings(keys)
		l.WithFields(logrus.Fields{
			"section": section,
			"keys":    strings.Join(keys, ","),
		}).Error("Unknown configuration detected")
		err = errors.New("unknown configuration detected")
	}

	if len(c.YAMLUnknownKeys) != 0 {
		l.WithField("keys", strings.Join(c.YAMLUnknownKeys, ",")).Error("Unknown configuration detected")
		err = errors.New("unknown configuration detected")
	}

	if len(c.UnusedKeyPositions) != 0 {
		detectedUnknown("top-level", c.UnusedKeyPositions)
	}

	if c.Server != nil {
		if len(c.Server.UnusedKeyPositions) != 0 {
			detectedUnknown("server", c.Server.UnusedKeyPositions)
		}

		if cs := c.Server.CASubject; cs != nil && len(cs.UnusedKeyPositions) != 0 {
			detectedUnknown("ca_subject", cs.UnusedKeyPositions)
		}

		if lr := c.Server.LogFileRotation; lr != nil && len(lr.UnusedKeyPositions) != 0 {
			detectedUnknown("log_file_rotation", lr.UnusedKeyPositions)
		}

		if rl := c.Server.RateLimit; len(rl.UnusedKeyPositions) != 0 {
			detectedUnknown("ratelimit", rl.UnusedKeyPositions)
		}

		// TODO: Re-enable unused key detection for experimental config. See
		// https://github.com/spiffe/spire/issues/1101 for more information
		//
		// if len(c.Server.Experimental.UnusedKeyPositions) != 0 {
		//	detectedUnknown("experimental", c.Server.Experimental.UnusedKeyPositions)
		// }

		if c.Server.Federation != nil {
			// TODO: Re-enable unused key detection for federation config. See
			// https://github.com/spiffe/spire/issues/1101 for more information
			//
			// if len(c.Server.Federation.UnusedKeyPositions) != 0 {
			//	detectedUnknown("federation", c.Server.Federation.UnusedKeyPositions)
			// }

			if c.Server.Federation.BundleEndpoint != nil {
				if len(c.Server.Federation.BundleEndpoint.UnusedKeyPositions) != 0 {
					detectedUnknown("bundle endpoint", c.Server.Federation.BundleEndpoint.UnusedKeyPositions)
				}

				if bea := c.Server.Federation.BundleEndpoint.ACME; bea != nil && len(bea.UnusedKeyPositions) != 0 {
					detectedUnknown("bundle endpoint ACME", bea.UnusedKeyPositions)
				}
			}

			// TODO: Re-enable unused key detection for bundle endpoint profile config. See
			// https://github.com/spiffe/spire/issues/1101 for more information
			//
			// for k, v := range c.Server.Federation.FederatesWith {
			//	if len(v.UnusedKeyPositions) != 0 {
			//		detectedUnknown(fmt.Sprintf("federates_with %q", k), v.UnusedKeyPositions)
			//	}
			// }
		}
	}

	// TODO: Re-enable unused key detection for telemetry. See
	// https://github.com/spiffe/spire/issues/1101 for more information
	//
	// if len(c.Telemetry.UnusedKeyPositions) != 0 {
	//	detectedUnknown("telemetry", c.Telemetry.UnusedKeyPositions)
	// }

	if p := c.Telemetry.Prometheus; p != nil && len(p.UnusedKeyPositions) != 0 {
		detectedUnknown("Prometheus", p.UnusedKeyPositions)
	}

	for _, v := range c.Telemetry.DogStatsd {
		if len(v.UnusedKeyPositions) != 0 {
			detectedUnknown("DogStatsd", v.UnusedKeyPositions)
		}
	}

	for _, v := range c.Telemetry.Statsd {
		if len(v.UnusedKeyPositions) != 0 {
			detectedUnknown("Statsd", v.UnusedKeyPositions)
		}
	}

	for _, v := range c.Telemetry.M3 {
		if len(v.UnusedKeyPositions) != 0 {
			detectedUnknown("M3", v.UnusedKeyPositions)
		}
	}

	if p := c.Telemetry.InMem; p != nil && len(p.UnusedKeyPositions) != 0 {
		detectedUnknown("InMem", p.UnusedKeyPositions)
	}

	if len(c.HealthChecks.UnusedKeyPositions) != 0 {
		detectedUnknown("health check", c.HealthChecks.UnusedKeyPositions)
	}

	return err
}

func defaultConfig() *Config {
	return &Config{
		Server: &serverConfig{
			BindAddress:  "0.0.0.0",
			BindPort:     8081,
			CATTL:        credtemplate.DefaultX509CATTL.String(),
			LogLevel:     defaultLogLevel,
			LogFormat:    log.DefaultFormat,
			Experimental: experimentalConfig{},
		},
	}
}

// hasCompatibleTTL checks if we can guarantee the configured SVID TTL given the
// configured CA TTL. If we detect that a new SVID TTL may be cut short due to
// a scheduled CA rotation, this function will return false. This method should
// be called for each SVID TTL we may use
func hasCompatibleTTL(caTTL time.Duration, svidTTL time.Duration) bool {
	return svidTTL <= ca.MaxSVIDTTLForCATTL(caTTL)
}

// printMaxSVIDTTL calculates the display string for a sufficiently short SVID TTL
func printMaxSVIDTTL(caTTL time.Duration) string {
	return printDuration(ca.MaxSVIDTTLForCATTL(caTTL))
}

// printMinCATTL calculates the display string for a sufficiently large CA TTL
func printMinCATTL(svidTTL time.Duration) string {
	return printDuration(ca.MinCATTLForSVIDTTL(svidTTL))
}

func printDuration(d time.Duration) string {
	s := d.Truncate(time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = s[:len(s)-2]
	}
	if strings.HasSuffix(s, "h0m") {
		s = s[:len(s)-2]
	}
	return s
}

func isPKIXNameEmpty(name pkix.Name) bool {
	// pkix.Name contains slices which make it directly incomparable. We could
	// do a field by field check since it is unlikely that pkix.Name will grow,
	// but reflect.DeepEqual is more convenient and safe for this particular
	// use.
	return reflect.DeepEqual(name, pkix.Name{})
}
