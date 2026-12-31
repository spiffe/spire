package run

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"dario.cat/mergo"
	"github.com/google/go-cmp/cmp"
	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	"github.com/hashicorp/hcl/hcl/token"
	"github.com/mitchellh/cli"
	"github.com/sirupsen/logrus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"github.com/spiffe/spire/pkg/agent"
	"github.com/spiffe/spire/pkg/agent/broker"
	"github.com/spiffe/spire/pkg/agent/client"
	"github.com/spiffe/spire/pkg/agent/manager"
	"github.com/spiffe/spire/pkg/agent/plugin/keymanager"
	"github.com/spiffe/spire/pkg/agent/trustbundlesources"
	"github.com/spiffe/spire/pkg/agent/workloadkey"
	"github.com/spiffe/spire/pkg/common/catalog"
	common_cli "github.com/spiffe/spire/pkg/common/cli"
	"github.com/spiffe/spire/pkg/common/config"
	"github.com/spiffe/spire/pkg/common/errorutil"
	"github.com/spiffe/spire/pkg/common/fflag"
	"github.com/spiffe/spire/pkg/common/health"
	"github.com/spiffe/spire/pkg/common/idutil"
	"github.com/spiffe/spire/pkg/common/log"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/tlspolicy"
	"github.com/spiffe/spire/pkg/common/yamlconfig"
)

const (
	commandName = "run"

	defaultConfigPath = "conf/agent/agent.conf"

	// TODO: Make my defaults sane
	defaultDataDir                     = "."
	defaultLogLevel                    = "INFO"
	defaultDefaultSVIDName             = "default"
	defaultDefaultBundleName           = "ROOTCA"
	defaultDefaultAllBundlesName       = "ALL"
	defaultDisableSPIFFECertValidation = false

	minimumAvailabilityTarget = 24 * time.Hour
)

// Config contains all available configurables, arranged by section
type Config struct {
	Agent              *agentConfig           `hcl:"agent"        yaml:"agent"`
	Plugins            ast.Node               `hcl:"plugins"      yaml:"-"`
	PluginsRaw         *yamlconfig.Raw        `hcl:"-" yaml:"plugins"`
	YAMLUnknownKeys    []string               `hcl:"-" yaml:"-"`
	ConfigFormat       catalog.ConfigFormat   `hcl:"-" yaml:"-"`
	Telemetry          telemetry.FileConfig   `hcl:"telemetry"    yaml:"telemetry"`
	HealthChecks       health.Config          `hcl:"health_checks" yaml:"health_checks"`
	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

type agentConfig struct {
	DataDir                       string              `hcl:"data_dir" yaml:"data_dir"`
	AdminSocketPath               string              `hcl:"admin_socket_path" yaml:"admin_socket_path"`
	InsecureBootstrap             bool                `hcl:"insecure_bootstrap" yaml:"insecure_bootstrap"`
	RebootstrapMode               string              `hcl:"rebootstrap_mode" yaml:"rebootstrap_mode"`
	RebootstrapDelay              string              `hcl:"rebootstrap_delay" yaml:"rebootstrap_delay"`
	JoinToken                     string              `hcl:"join_token" yaml:"join_token"`
	JoinTokenFile                 string              `hcl:"join_token_file" yaml:"join_token_file"`
	LogFile                       string              `hcl:"log_file" yaml:"log_file"`
	LogFileRotation               *log.RotationConfig `hcl:"log_file_rotation" yaml:"log_file_rotation"`
	LogFormat                     string              `hcl:"log_format" yaml:"log_format"`
	LogLevel                      string              `hcl:"log_level" yaml:"log_level"`
	LogSelectors                  []string            `hcl:"log_selectors" yaml:"log_selectors"`
	LogSourceLocation             bool                `hcl:"log_source_location" yaml:"log_source_location"`
	SDS                           sdsConfig           `hcl:"sds" yaml:"sds"`
	ServerAddress                 string              `hcl:"server_address" yaml:"server_address"`
	ServerPort                    int                 `hcl:"server_port" yaml:"server_port"`
	SocketPath                    string              `hcl:"socket_path" yaml:"socket_path"`
	AllowPIDFDUIDGIDMismatch      bool                `hcl:"allow_pidfd_uid_gid_mismatch" yaml:"allow_pidfd_uid_gid_mismatch"`
	DisableWorkloadAPI            bool                `hcl:"disable_workload_api" yaml:"disable_workload_api"`
	DisableSDSAPI                 bool                `hcl:"disable_sds_api" yaml:"disable_sds_api"`
	AgentSVIDKeyType              string              `hcl:"agent_svid_key_type" yaml:"agent_svid_key_type"`
	WorkloadX509SVIDKeyType       string              `hcl:"workload_x509_svid_key_type" yaml:"workload_x509_svid_key_type"`
	TrustBundleFormat             string              `hcl:"trust_bundle_format" yaml:"trust_bundle_format"`
	TrustBundlePath               string              `hcl:"trust_bundle_path" yaml:"trust_bundle_path"`
	TrustBundleSpiffeWorkloadAPI  string              `hcl:"trust_bundle_spiffe_workload_api" yaml:"trust_bundle_spiffe_workload_api"`
	TrustBundleUnixSocket         string              `hcl:"trust_bundle_unix_socket" yaml:"trust_bundle_unix_socket"`
	TrustBundleURL                string              `hcl:"trust_bundle_url" yaml:"trust_bundle_url"`
	TrustDomain                   string              `hcl:"trust_domain" yaml:"trust_domain"`
	AllowUnauthenticatedVerifiers bool                `hcl:"allow_unauthenticated_verifiers" yaml:"allow_unauthenticated_verifiers"`
	AllowedForeignJWTClaims       []string            `hcl:"allowed_foreign_jwt_claims" yaml:"allowed_foreign_jwt_claims"`
	AvailabilityTarget            string              `hcl:"availability_target" yaml:"availability_target"`
	X509SVIDCacheMaxSize          int                 `hcl:"x509_svid_cache_max_size" yaml:"x509_svid_cache_max_size"`
	JWTSVIDCacheMaxSize           int                 `hcl:"jwt_svid_cache_max_size" yaml:"jwt_svid_cache_max_size"`

	AuthorizedDelegates []string `hcl:"authorized_delegates" yaml:"authorized_delegates"`

	TLSConfig *tlspolicy.TLSConfig `hcl:"tls_config" yaml:"tls_config"`

	AllowPIDFDUIDGIDMismatchFlag *bool  `hcl:"-" yaml:"-"`
	ConfigPath                   string `yaml:"-"`
	ExpandEnv                    bool   `yaml:"-"`

	// Undocumented configurables
	ProfilingEnabled bool               `hcl:"profiling_enabled" yaml:"profiling_enabled"`
	ProfilingPort    int                `hcl:"profiling_port"    yaml:"profiling_port"`
	ProfilingFreq    int                `hcl:"profiling_freq"    yaml:"profiling_freq"`
	ProfilingNames   []string           `hcl:"profiling_names"   yaml:"profiling_names"`
	Experimental     experimentalConfig `hcl:"experimental"      yaml:"experimental"`

	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

// brokerHCLConfig is the HCL block for the SPIFFE Broker API endpoint:
//
//	broker {
//	    # At least one of these MUST be set; both MAY be set to expose the
//	    # broker endpoint over both transports simultaneously (e.g., UDS
//	    # for a local sidecar broker AND TCP for a remote broker).
//	    socket_path       = "/run/spire/agent/broker.sock"   # POSIX-only UDS
//	    bind_address      = "0.0.0.0:8443"                   # TCP, both platforms
//	    reattest_interval = "10m"                             # default
//	    reattest_jitter   = 0.1                               # default
//
//	    brokers = [
//	        {
//	            id = "spiffe://example.org/some/broker"
//	            allowed_reference_types = [
//	                {
//	                    type_url = "type.googleapis.com/spiffe.broker.KubernetesObjectReference"
//	                    allow_over_tcp = true
//	                },
//	            ]
//	        },
//	        {
//	            # A broker that performs its own workload attestation and maps
//	            # the result onto selectors. The reference type must be named
//	            # verbatim (the "*" wildcard does not grant it) and requires a
//	            # selector_assertion block.
//	            id = "spiffe://example.org/service/spire-identity-exchange"
//	            allowed_reference_types = [
//	                { type_url = "type.googleapis.com/spire.api.types.SelectorReference" },
//	            ]
//	            selector_assertion {
//	                allowed_selector_types = ["k8s_psat", "github_actions"]
//	                max_selectors          = 128
//	            }
//	        },
//	    ]
//	}
type brokerHCLConfig struct {
	// SocketPath binds the broker endpoint to a Unix domain socket at the
	// given path. POSIX-only.
	SocketPath string `hcl:"socket_path" yaml:"socket_path"`

	// BindAddress binds the broker endpoint to a TCP address ("host:port").
	// Works on both POSIX and Windows.
	BindAddress string `hcl:"bind_address" yaml:"bind_address"`

	// ReattestInterval is how often active X.509-SVID subscriptions re-attest
	// their workload reference. Defaults to 10 minutes and must be at least
	// 1 minute.
	ReattestInterval string `hcl:"reattest_interval" yaml:"reattest_interval"`

	// ReattestJitter is the fraction of ReattestInterval used to jitter each
	// re-attestation interval. Defaults to 0.1.
	ReattestJitter *float64 `hcl:"reattest_jitter" yaml:"reattest_jitter"`

	// Brokers enumerates the brokers authorized to talk to this agent's
	// broker endpoint. Each entry's `id` is any valid SPIFFE ID; cross-
	// trust-domain broker identities are allowed.
	Brokers []brokerHCLEntry `hcl:"brokers" yaml:"brokers"`

	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

type brokerHCLEntry struct {
	ID string `hcl:"id" yaml:"id"`

	// AllowedReferenceTypes restricts which WorkloadReference types this
	// broker may use. Each entry's type_url is the verbatim protobuf type
	// URL that the workload attestor plugin inspects. Use `"*"` to allow
	// any reference type the agent can attest for itself. Must list at least
	// one entry.
	AllowedReferenceTypes []brokerAllowedReferenceTypeHCLEntry `hcl:"allowed_reference_types" yaml:"allowed_reference_types"`

	// SelectorAssertion configures this broker's use of reference types that
	// carry selectors the broker asserts itself. Required when, and only when,
	// allowed_reference_types names such a type.
	SelectorAssertion *brokerSelectorAssertionHCLConfig `hcl:"selector_assertion" yaml:"selector_assertion"`

	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

type brokerAllowedReferenceTypeHCLEntry struct {
	// TypeURL is the verbatim protobuf type URL the workload attestor plugin
	// inspects. The wildcard `"*"` allows any reference type the agent can
	// attest for itself; it does not grant reference types carrying asserted
	// selectors.
	TypeURL string `hcl:"type_url" yaml:"type_url"`

	// AllowOverTCP permits this reference type over the TCP listener. The
	// default is false, so the reference type is only allowed over UDS.
	//
	// Setting it on a reference type carrying asserted selectors is allowed but
	// consequential: unlike the reference types the agent attests for itself, it
	// puts unattested selector assertion on the network.
	AllowOverTCP bool `hcl:"allow_over_tcp" yaml:"allow_over_tcp"`

	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

// brokerSelectorAssertionHCLConfig is the per-broker policy for asserted
// selectors. A broker with this block supplies selectors directly instead of
// naming a workload the agent attests, so the agent accepts them as already
// attested and this block is what bounds them.
type brokerSelectorAssertionHCLConfig struct {
	// AllowedSelectorTypes lists the selector types this broker may assert
	// (e.g. "k8s_psat"). Must list at least one entry; the wildcard is not
	// accepted.
	AllowedSelectorTypes []string `hcl:"allowed_selector_types" yaml:"allowed_selector_types"`

	// MaxSelectors caps how many selectors one reference may carry. Defaults
	// to 128 when unset.
	MaxSelectors int `hcl:"max_selectors" yaml:"max_selectors"`

	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

// brokerBindAddrs resolves the broker endpoint's listener addresses from
// the HCL block. Returns one address per configured transport (TCP via
// `bind_address`, UDS via `socket_path`). Both MAY be set; at least one
// MUST be set. The TCP branch is platform-agnostic and resolved here; the
// UDS branch delegates to `brokerSocketAddr` which is defined per platform
// (POSIX has UDS support; Windows rejects with an error).
func (c *agentConfig) brokerBindAddrs() ([]net.Addr, error) {
	sp, ba := c.Experimental.Broker.SocketPath, c.Experimental.Broker.BindAddress
	if sp == "" && ba == "" {
		return nil, errors.New("experimental.broker requires socket_path, bind_address, or both")
	}
	var addrs []net.Addr
	if sp != "" {
		//nolint: staticcheck,nolintlint // staticcheck because brokerSocketAddr always returns an error on Windows, nolintlint because this lint does nothing on linux
		uds, err := c.brokerSocketAddr()
		//nolint: staticcheck,nolintlint // same here because the linter complains about both of these lines
		if err != nil {
			return nil, err
		}
		addrs = append(addrs, uds)
	}
	if ba != "" {
		tcp, err := net.ResolveTCPAddr("tcp", ba)
		if err != nil {
			return nil, fmt.Errorf("invalid experimental.broker.bind_address %q: %w", ba, err)
		}
		addrs = append(addrs, tcp)
	}
	return addrs, nil
}

const minBrokerReattestInterval = time.Minute

func brokerReattestIntervalFromHCL(in string) (time.Duration, error) {
	if in == "" {
		return 0, nil
	}
	interval, err := time.ParseDuration(in)
	if err != nil {
		return 0, fmt.Errorf("experimental.broker.reattest_interval: %w", err)
	}
	if interval < minBrokerReattestInterval {
		return 0, fmt.Errorf("experimental.broker.reattest_interval must be at least %s", minBrokerReattestInterval)
	}
	return interval, nil
}

func brokerReattestJitterFromHCL(in *float64) (*float64, error) {
	if in == nil {
		return nil, nil
	}
	if *in < 0 || *in >= 1 {
		return nil, fmt.Errorf("experimental.broker.reattest_jitter (%.2f) must be in the [0, 1) range", *in)
	}
	jitter := *in
	return &jitter, nil
}

func brokerAllowedReferenceTypesFromHCL(brokerID string, in []brokerAllowedReferenceTypeHCLEntry) ([]broker.AllowedReferenceType, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("experimental.broker.brokers[%s].allowed_reference_types: must list at least one reference type URL", brokerID)
	}
	out := make([]broker.AllowedReferenceType, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for i, allowed := range in {
		if allowed.TypeURL == "" {
			return nil, fmt.Errorf("experimental.broker.brokers[%s].allowed_reference_types[%d].type_url: must be specified", brokerID, i)
		}
		// Entries are keyed by type URL downstream, so a repeated type URL
		// would silently let the last entry win (including its
		// allow_over_tcp). Reject it instead.
		if _, ok := seen[allowed.TypeURL]; ok {
			return nil, fmt.Errorf("experimental.broker.brokers[%s].allowed_reference_types[%d].type_url: duplicate reference type %q", brokerID, i, allowed.TypeURL)
		}
		seen[allowed.TypeURL] = struct{}{}
		// The wildcard may only be combined with reference types it does not
		// grant, i.e. those requiring an explicit grant.
		if allowed.TypeURL == "*" {
			for j, other := range in {
				if j == i || other.TypeURL == "*" {
					continue
				}
				if !broker.RequiresExplicitGrant(other.TypeURL) {
					return nil, fmt.Errorf("experimental.broker.brokers[%s].allowed_reference_types: wildcard \"*\" may only be combined with reference types that require an explicit grant", brokerID)
				}
			}
		}
		out = append(out, broker.AllowedReferenceType{
			TypeURL:      allowed.TypeURL,
			AllowOverTCP: allowed.AllowOverTCP,
		})
	}
	return out, nil
}

// brokerSelectorAssertionFromHCL validates the selector_assertion block against
// the broker's reference type list. The block and a selector-bearing reference
// type are required together: one without the other is always a mistake.
func brokerSelectorAssertionFromHCL(brokerID string, in *brokerSelectorAssertionHCLConfig, allowed []broker.AllowedReferenceType) (*broker.SelectorAssertion, error) {
	// Match the way the runtime does: on the message name, not the verbatim
	// type URL. A non-canonical prefix still resolves to a SelectorReference at
	// request time, so it must require this block here too.
	var selectorReferenceTypeURL string
	for _, a := range allowed {
		if broker.RequiresExplicitGrant(a.TypeURL) {
			selectorReferenceTypeURL = a.TypeURL
			break
		}
	}
	namesSelectorReference := selectorReferenceTypeURL != ""

	if in == nil {
		if namesSelectorReference {
			return nil, fmt.Errorf("experimental.broker.brokers[%s]: reference type %q requires a selector_assertion block", brokerID, selectorReferenceTypeURL)
		}
		return nil, nil
	}
	if !namesSelectorReference {
		return nil, fmt.Errorf("experimental.broker.brokers[%s].selector_assertion: requires reference type %q in allowed_reference_types", brokerID, broker.SelectorReferenceTypeURL)
	}

	if len(in.AllowedSelectorTypes) == 0 {
		return nil, fmt.Errorf("experimental.broker.brokers[%s].selector_assertion.allowed_selector_types: must list at least one selector type", brokerID)
	}
	seen := make(map[string]struct{}, len(in.AllowedSelectorTypes))
	selectorTypes := make([]string, 0, len(in.AllowedSelectorTypes))
	for i, selectorType := range in.AllowedSelectorTypes {
		switch {
		case selectorType == "":
			return nil, fmt.Errorf("experimental.broker.brokers[%s].selector_assertion.allowed_selector_types[%d]: must not be empty", brokerID, i)
		case selectorType == "*":
			return nil, fmt.Errorf("experimental.broker.brokers[%s].selector_assertion.allowed_selector_types[%d]: wildcard \"*\" is not supported; list selector types explicitly", brokerID, i)
		case strings.Contains(selectorType, ":"):
			return nil, fmt.Errorf("experimental.broker.brokers[%s].selector_assertion.allowed_selector_types[%d]: selector type must not contain ':'", brokerID, i)
		}
		if _, ok := seen[selectorType]; ok {
			continue
		}
		seen[selectorType] = struct{}{}
		selectorTypes = append(selectorTypes, selectorType)
	}

	// Zero is indistinguishable from unset in HCL, so it means "use the
	// default". Only a negative value is an error.
	if in.MaxSelectors < 0 {
		return nil, fmt.Errorf("experimental.broker.brokers[%s].selector_assertion.max_selectors: must not be negative; omit it to use the default", brokerID)
	}

	return &broker.SelectorAssertion{
		AllowedSelectorTypes: selectorTypes,
		MaxSelectors:         in.MaxSelectors,
	}, nil
}

type sdsConfig struct {
	DefaultSVIDName             string `hcl:"default_svid_name"              yaml:"default_svid_name"`
	DefaultBundleName           string `hcl:"default_bundle_name"            yaml:"default_bundle_name"`
	DefaultAllBundlesName       string `hcl:"default_all_bundles_name"       yaml:"default_all_bundles_name"`
	DisableSPIFFECertValidation bool   `hcl:"disable_spiffe_cert_validation" yaml:"disable_spiffe_cert_validation"`
}

type workloadAPIRateLimitConfig struct {
	FetchX509SVID    *int `hcl:"fetch_x509_svid" yaml:"fetch_x509_svid"`
	FetchJWTSVID     *int `hcl:"fetch_jwt_svid" yaml:"fetch_jwt_svid"`
	FetchX509Bundles *int `hcl:"fetch_x509_bundles" yaml:"fetch_x509_bundles"`
	FetchJWTBundles  *int `hcl:"fetch_jwt_bundles" yaml:"fetch_jwt_bundles"`
	FetchWITSVID     *int `hcl:"fetch_wit_svid" yaml:"fetch_wit_svid"`
	FetchWITBundles  *int `hcl:"fetch_wit_bundles" yaml:"fetch_wit_bundles"`
	StreamSecrets    *int `hcl:"stream_secrets" yaml:"stream_secrets"`
	FetchSecrets     *int `hcl:"fetch_secrets" yaml:"fetch_secrets"`

	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

type syncRetryBackoffConfig struct {
	// MaxInterval is the upper limit of the interval between retries.
	// Defaults to 48 times the sync interval, capped at 8 minutes.
	MaxInterval string `hcl:"max_interval" yaml:"max_interval"`

	// BackoffMultiplier is the factor the interval is multiplied by after
	// each failed synchronization. Defaults to 1.5.
	BackoffMultiplier *float64 `hcl:"backoff_multiplier" yaml:"backoff_multiplier"`

	// Jitter is the fraction of the interval the interval is randomized by.
	// Defaults to 0.10.
	Jitter *float64 `hcl:"jitter" yaml:"jitter"`

	UnusedKeyPositions map[string][]token.Pos `hcl:",unusedKeyPositions" yaml:"-"`
}

type experimentalConfig struct {
	EnableYAMLConfig          bool   `hcl:"-" yaml:"enable_yaml_config"`
	SyncInterval              string `hcl:"sync_interval" yaml:"sync_interval"`
	JWTSVIDCacheHitTimeout    string `hcl:"jwt_svid_cache_hit_timeout" yaml:"jwt_svid_cache_hit_timeout"`
	RPCTimeout                string `hcl:"rpc_timeout" yaml:"rpc_timeout"`
	MaxBundleWorkers          int    `hcl:"max_bundle_workers" yaml:"max_bundle_workers"`
	NamedPipeName             string `hcl:"named_pipe_name" yaml:"named_pipe_name"`
	AdminNamedPipeName        string `hcl:"admin_named_pipe_name" yaml:"admin_named_pipe_name"`
	RequirePQKEM              bool   `hcl:"require_pq_kem" yaml:"require_pq_kem"`
	ServerLoadBalancingConfig string `hcl:"server_load_balancing_config" yaml:"server_load_balancing_config"`
	EnableWITSVIDs            bool   `hcl:"enable_wit_svids" yaml:"enable_wit_svids"`
	WITSVIDCacheMaxSize       int    `hcl:"wit_svid_cache_max_size" yaml:"wit_svid_cache_max_size"`

	// SyncRetryBackoff holds the configuration of the exponential backoff
	// applied between failed synchronizations with the server.
	SyncRetryBackoff *syncRetryBackoffConfig `hcl:"sync_retry_backoff" yaml:"sync_retry_backoff"`

	// UseXDS resolves the SPIRE server through xDS instead of DNS.
	// server_address becomes an xDS listener name (server_port must be unset) so
	// an xDS management server can drive locality-aware routing and
	// priority-based failover across the servers in the trust domain. The
	// management server endpoint and this agent's node locality are configured
	// out-of-band via the gRPC xDS bootstrap (GRPC_XDS_BOOTSTRAP /
	// GRPC_XDS_BOOTSTRAP_CONFIG).
	UseXDS bool `hcl:"use_xds" yaml:"use_xds"`

	RateLimit workloadAPIRateLimitConfig `hcl:"ratelimit" yaml:"ratelimit"`

	// Broker holds the configuration for the SPIFFE Broker API endpoint
	// (distinct from the Delegated Identity API's authorized_delegates).
	// Kept under `experimental` while the spec stabilizes — breaking
	// changes may land before this moves to the top-level config.
	Broker *brokerHCLConfig `hcl:"broker" yaml:"broker"`

	Flags fflag.RawConfig `hcl:"feature_flags" yaml:"feature_flags"`
}

type Command struct {
	ctx                context.Context
	logOptions         []log.Option
	env                *common_cli.Env
	allowUnknownConfig bool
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

// Help prints the agent cmd usage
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

func LoadConfig(name string, args []string, logOptions []log.Option, output io.Writer, allowUnknownConfig bool) (*agent.Config, error) {
	return loadConfig(name, args, logOptions, output, allowUnknownConfig, false)
}

// LoadConfigForValidation loads the configuration without opening log_file, so
// that validating the config of a running agent does not touch its log.
func LoadConfigForValidation(name string, args []string, logOptions []log.Option, output io.Writer) (*agent.Config, error) {
	return loadConfig(name, args, logOptions, output, false, true)
}

func loadConfig(name string, args []string, logOptions []log.Option, output io.Writer, allowUnknownConfig, skipLogFile bool) (*agent.Config, error) {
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

	err = fflag.Load(input.Agent.Experimental.Flags)
	if err != nil {
		return nil, fmt.Errorf("error loading feature flags: %w", err)
	}

	return newAgentConfig(input, logOptions, allowUnknownConfig, skipLogFile)
}

func (cmd *Command) Run(args []string) int {
	c, err := LoadConfig(commandName, args, cmd.logOptions, cmd.env.Stderr, cmd.allowUnknownConfig)
	if err != nil {
		_, _ = fmt.Fprintln(cmd.env.Stderr, err)
		return 1
	}

	if err := prepareEndpoints(c); err != nil {
		fmt.Fprintln(cmd.env.Stderr, err)
		return 1
	}

	a := agent.New(c)

	ctx := cmd.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	err = a.Run(ctx)
	if err != nil && !errorutil.IsCanceled(err) {
		c.Log.WithError(err).Error("Agent crashed")
		return 1
	}

	c.Log.Info("Agent stopped gracefully")
	return 0
}

func (*Command) Synopsis() string {
	return "Runs the agent"
}

func (c *agentConfig) validate() error {
	if c == nil {
		return errors.New("agent section must be configured")
	}

	// Validate join token configuration
	if c.JoinToken != "" && c.JoinTokenFile != "" {
		return errors.New("only one of join_token or join_token_file can be specified, not both")
	}

	if c.ServerAddress == "" {
		return errors.New("server_address must be configured")
	}

	if c.ServerPort == 0 && !c.Experimental.UseXDS {
		return errors.New("server_port must be configured")
	}

	if c.ServerPort != 0 && c.Experimental.UseXDS {
		return errors.New("server_port cannot be used with use_xds; the port comes from the xDS server")
	}

	// xDS delivers its own service config, which overrides the default one.
	if c.Experimental.UseXDS && c.Experimental.ServerLoadBalancingConfig != "" {
		return errors.New("server_load_balancing_config cannot be used with use_xds")
	}

	if c.TrustDomain == "" {
		return errors.New("trust_domain must be configured")
	}

	if c.LogFileRotation != nil {
		if c.LogFile == "" {
			return errors.New("log_file must be configured to use log_file_rotation")
		}
		if err := c.LogFileRotation.Validate(); err != nil {
			return fmt.Errorf("invalid log_file_rotation configuration: %w", err)
		}
	}

	// If insecure_bootstrap is set, trust_bundle_path, trust_bundle_url, or trust_bundle_spiffe_workload_api cannot be set
	// If trust_bundle_url is set, download the trust bundle using HTTP and parse it from memory
	// If trust_bundle_path is set, parse the trust bundle file on disk
	// If trust_bundle_spiffe_workload_api is set, fetch the trust bundle from the specified SPIFFE Workload API endpoint
	// Only one can be set
	// The trust bundle URL must start with HTTPS
	if c.TrustBundleSpiffeWorkloadAPI != "" {
		switch {
		case c.InsecureBootstrap:
			return errors.New("only one of insecure_bootstrap or trust_bundle_spiffe_workload_api can be specified, not both")
		case c.TrustBundleURL != "":
			return errors.New("only one of trust_bundle_url or trust_bundle_spiffe_workload_api can be specified, not both")
		case c.TrustBundlePath != "":
			return errors.New("only one of trust_bundle_path or trust_bundle_spiffe_workload_api can be specified, not both")
		case c.TrustBundleUnixSocket != "":
			return errors.New("trust_bundle_unix_socket can not be used with trust_bundle_spiffe_workload_api")
		}
		if err := workloadapi.ValidateAddress(c.TrustBundleSpiffeWorkloadAPI); err != nil {
			return fmt.Errorf("trust_bundle_spiffe_workload_api is not a valid SPIFFE Workload API endpoint address: %w", err)
		}
	}

	if c.InsecureBootstrap {
		switch {
		case c.TrustBundleURL != "" && c.TrustBundlePath != "":
			return errors.New("only one of insecure_bootstrap, trust_bundle_url, or trust_bundle_path can be specified, not the three options")
		case c.TrustBundleURL != "":
			return errors.New("only one of insecure_bootstrap or trust_bundle_url can be specified, not both")
		case c.TrustBundlePath != "":
			return errors.New("only one of insecure_bootstrap or trust_bundle_path can be specified, not both")
		}
	} else if c.TrustBundlePath == "" && c.TrustBundleURL == "" && c.TrustBundleSpiffeWorkloadAPI == "" {
		return errors.New("trust_bundle_path, trust_bundle_url, or trust_bundle_spiffe_workload_api must be configured unless insecure_bootstrap is set")
	}

	if c.TrustBundleURL != "" && c.TrustBundlePath != "" {
		return errors.New("only one of trust_bundle_url or trust_bundle_path can be specified, not both")
	}

	if c.TrustBundleFormat != trustbundlesources.BundleFormatPEM && c.TrustBundleFormat != trustbundlesources.BundleFormatSPIFFE {
		return fmt.Errorf("invalid value for trust_bundle_format, expected %q or %q", trustbundlesources.BundleFormatPEM, trustbundlesources.BundleFormatSPIFFE)
	}

	if c.TrustBundleUnixSocket != "" && c.TrustBundleURL == "" {
		return errors.New("if trust_bundle_unix_socket is specified, so must be trust_bundle_url")
	}
	if c.TrustBundleURL != "" {
		u, err := url.Parse(c.TrustBundleURL)
		if err != nil {
			return fmt.Errorf("unable to parse trust bundle URL: %w", err)
		}
		if c.TrustBundleUnixSocket != "" {
			if u.Scheme != "http" {
				return errors.New("trust bundle URL must start with http:// when used with trust bundle unix socket")
			}
			params := u.Query()
			for key := range params {
				if strings.HasPrefix(key, "spiffe-") {
					return errors.New("trust_bundle_url query params can not start with spiffe-")
				}
				if strings.HasPrefix(key, "spire-") {
					return errors.New("trust_bundle_url query params can not start with spire-")
				}
			}
		} else if u.Scheme != "https" {
			return errors.New("trust bundle URL must start with https://")
		}
	}

	return c.validateOS()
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

func parseFlags(name string, args []string, output io.Writer) (*agentConfig, error) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(output)
	c := &agentConfig{}

	flags.StringVar(&c.ConfigPath, "config", defaultConfigPath, "Path to a SPIRE config file")
	flags.StringVar(&c.DataDir, "dataDir", "", "A directory the agent can use for its runtime data")
	flags.StringVar(&c.JoinToken, "joinToken", "", "An optional token which has been generated by the SPIRE server")
	flags.StringVar(&c.JoinTokenFile, "joinTokenFile", "", "Path to a file containing an optional join token which has been generated by the SPIRE server")
	flags.StringVar(&c.LogFile, "logFile", "", "File to write logs to")
	flags.StringVar(&c.LogFormat, "logFormat", "", "'text' or 'json'")
	flags.StringVar(&c.LogLevel, "logLevel", "", "'debug', 'info', 'warn', or 'error'")
	flags.BoolVar(&c.LogSourceLocation, "logSourceLocation", false, "Include source file, line number and function name in log lines")
	flags.StringVar(&c.ServerAddress, "serverAddress", "", "IP address or DNS name of the SPIRE server")
	flags.IntVar(&c.ServerPort, "serverPort", 0, "Port number of the SPIRE server")
	flags.StringVar(&c.TrustDomain, "trustDomain", "", "The trust domain that this agent belongs to")
	flags.BoolFunc("allowPIDFDUIDGIDMismatch", "Skip the UID/GID check for Linux workload connections tracked by socket peer pidfd", func(value string) error {
		b, err := strconv.ParseBool(value)
		if err == nil {
			c.AllowPIDFDUIDGIDMismatchFlag = &b
		}
		return err
	})
	flags.BoolVar(&c.DisableWorkloadAPI, "disableWorkloadAPI", false, "Disable the SPIFFE Workload API")
	flags.BoolVar(&c.DisableSDSAPI, "disableSDSAPI", false, "Disable the Envoy SDS API")
	flags.StringVar(&c.TrustBundlePath, "trustBundle", "", "Path to the SPIRE server CA bundle")
	flags.StringVar(&c.TrustBundleURL, "trustBundleUrl", "", "URL to download the SPIRE server CA bundle")
	flags.StringVar(&c.TrustBundleFormat, "trustBundleFormat", "", fmt.Sprintf("Format of the bootstrap trust bundle, %q or %q", trustbundlesources.BundleFormatPEM, trustbundlesources.BundleFormatSPIFFE))
	flags.BoolVar(&c.AllowUnauthenticatedVerifiers, "allowUnauthenticatedVerifiers", false, "If true, the agent permits the retrieval of X509 certificate bundles by unregistered clients")
	flags.BoolVar(&c.InsecureBootstrap, "insecureBootstrap", false, "If true, the agent bootstraps without verifying the server's identity")
	flags.StringVar(&c.RebootstrapMode, "rebootstrapMode", "", "Can be one of 'never', 'auto', or 'always'")
	flags.StringVar(&c.RebootstrapDelay, "rebootstrapDelay", "", "The time to delay after seeing a x509 cert mismatch from the server before rebootstrapping")
	flags.BoolVar(&c.ExpandEnv, "expandEnv", false, "Expand environment variables in SPIRE config file")

	c.addOSFlags(flags)

	err := flags.Parse(args)
	if err != nil {
		return nil, err
	}

	return c, nil
}

func mergeInput(fileInput *Config, cliInput *agentConfig) (*Config, error) {
	c := &Config{Agent: &agentConfig{}}

	// Highest precedence first
	err := mergo.Merge(c.Agent, cliInput)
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

	// An explicit false on the command line must also override the file.
	if cliInput.AllowPIDFDUIDGIDMismatchFlag != nil {
		c.Agent.AllowPIDFDUIDGIDMismatch = *cliInput.AllowPIDFDUIDGIDMismatchFlag
	}
	return c, nil
}

func (c *agentConfig) endpointEnabled() bool {
	return !c.DisableWorkloadAPI || !c.DisableSDSAPI
}

func NewAgentConfig(c *Config, logOptions []log.Option, allowUnknownConfig bool) (*agent.Config, error) {
	return newAgentConfig(c, logOptions, allowUnknownConfig, false)
}

func parseSyncRetryBackoffConfig(c *syncRetryBackoffConfig, syncInterval time.Duration) (*manager.SyncRetryBackoffConfig, error) {
	out := &manager.SyncRetryBackoffConfig{
		Multiplier: c.BackoffMultiplier,
		Jitter:     c.Jitter,
	}

	if c.MaxInterval != "" {
		maxInterval, err := time.ParseDuration(c.MaxInterval)
		if err != nil {
			return nil, fmt.Errorf("could not parse sync_retry_backoff.max_interval: %w", err)
		}
		if maxInterval <= 0 {
			return nil, fmt.Errorf("sync_retry_backoff.max_interval (%s) must be greater than 0", maxInterval)
		}
		out.MaxInterval = maxInterval
	}

	if maxInterval := manager.EffectiveSyncRetryMaxInterval(syncInterval, out); maxInterval < syncInterval {
		return nil, fmt.Errorf("effective sync_retry_backoff.max_interval (%s) must not be less than the sync interval (%s)", maxInterval, syncInterval)
	}

	if c.BackoffMultiplier != nil && *c.BackoffMultiplier < 1 {
		return nil, fmt.Errorf("sync_retry_backoff.backoff_multiplier (%.2f) must not be less than 1", *c.BackoffMultiplier)
	}

	if c.Jitter != nil && (*c.Jitter < 0 || *c.Jitter >= 1) {
		return nil, fmt.Errorf("sync_retry_backoff.jitter (%.2f) must be in the [0, 1) range", *c.Jitter)
	}

	return out, nil
}

func newAgentConfig(c *Config, logOptions []log.Option, allowUnknownConfig, skipLogFile bool) (*agent.Config, error) {
	ac := &agent.Config{}

	if err := validateConfig(c); err != nil {
		return nil, err
	}

	ac.RebootstrapMode = c.Agent.RebootstrapMode
	switch ac.RebootstrapMode {
	case agent.RebootstrapNever:
	case agent.RebootstrapAuto:
	case agent.RebootstrapAlways:
	case "":
		ac.RebootstrapMode = agent.RebootstrapNever
	default:
		return nil, fmt.Errorf("unknown rebootstrap mode specified: %s", ac.RebootstrapMode)
	}
	if ac.RebootstrapMode != agent.RebootstrapNever && c.Agent.InsecureBootstrap {
		return nil, errors.New("insecure_bootstrap option can not be used with rebootstrapping")
	}

	if c.Agent.RebootstrapDelay == "" {
		c.Agent.RebootstrapDelay = "10m"
	}
	delay, err := time.ParseDuration(c.Agent.RebootstrapDelay)
	if err != nil {
		return nil, fmt.Errorf("error parsing rebootstrap delay duration: %w", err)
	}
	if delay < 0 {
		return nil, fmt.Errorf("rebootstrap_delay (%s) must not be negative", delay)
	}
	ac.RebootstrapDelay = delay

	if c.Agent.Experimental.SyncInterval != "" {
		var err error
		ac.SyncInterval, err = time.ParseDuration(c.Agent.Experimental.SyncInterval)
		if err != nil {
			return nil, fmt.Errorf("could not parse synchronization interval: %w", err)
		}
		if ac.SyncInterval <= 0 {
			return nil, fmt.Errorf("sync_interval (%s) must be greater than 0", ac.SyncInterval)
		}
	}

	if c.Agent.Experimental.UseXDS {
		if err := client.ValidateXDSBootstrap(); err != nil {
			return nil, fmt.Errorf("invalid xDS configuration: %w", err)
		}
		// With xDS the endpoint set (and port) is delivered by the management
		// server via EDS, so server_address is used as the xDS listener name
		// rather than a host:port.
		ac.ServerAddress, err = client.XDSTarget(c.Agent.ServerAddress)
		if err != nil {
			return nil, fmt.Errorf("invalid server_address: %w", err)
		}
	} else {
		ac.ServerAddress = fmt.Sprintf("dns:///%s", net.JoinHostPort(c.Agent.ServerAddress, strconv.Itoa(c.Agent.ServerPort)))
	}

	if err := client.ValidateLoadBalancingConfig(c.Agent.Experimental.ServerLoadBalancingConfig); err != nil {
		return nil, fmt.Errorf("invalid server_load_balancing_config: %w", err)
	}
	ac.ServerLoadBalancingConfig = c.Agent.Experimental.ServerLoadBalancingConfig

	logOptions = append(logOptions,
		log.WithLevel(c.Agent.LogLevel),
		log.WithFormat(c.Agent.LogFormat),
	)
	if c.Agent.LogSourceLocation {
		logOptions = append(logOptions, log.WithSourceLocation())
	}
	var reopenableFile log.ReopenableWriteCloser
	if c.Agent.LogFile != "" && !skipLogFile {
		var err error
		reopenableFile, err = log.NewOutputFile(c.Agent.LogFile, c.Agent.LogFileRotation)
		if err != nil {
			return nil, err
		}
		logOptions = append(logOptions, log.WithReopenableOutputFile(reopenableFile))
	}

	logger, err := log.NewLogger(logOptions...)
	if err != nil {
		return nil, fmt.Errorf("could not start logger: %w", err)
	}
	ac.Log = logger

	if reopenableFile != nil {
		ac.LogReopener = log.ReopenOnSignal(logger, reopenableFile)
	}

	if c.Agent.Experimental.UseXDS {
		logger.Warn("use_xds is experimental and may change or be removed in a future release")
	}

	if c.Agent.Experimental.JWTSVIDCacheHitTimeout != "" {
		var err error
		timeout, err := time.ParseDuration(c.Agent.Experimental.JWTSVIDCacheHitTimeout)
		if err != nil {
			return nil, fmt.Errorf("could not parse jwt_svid_cache_hit_timeout: %w", err)
		}
		if timeout < 5*time.Second {
			return nil, fmt.Errorf("jwt_svid_cache_hit_timeout (%s) must be greater than %s", timeout, 5*time.Second)
		}
		if timeout >= 30*time.Second {
			return nil, fmt.Errorf("jwt_svid_cache_hit_timeout (%s) must be less than %s", timeout, 30*time.Second)
		}
		client.SetJWTSVIDCacheHitTimeout(timeout)
		logger.Warn("The use of 'jwt_svid_cache_hit_timeout' is experimental")
	}

	if c.Agent.Experimental.SyncRetryBackoff != nil {
		syncInterval := ac.SyncInterval
		if syncInterval == 0 {
			syncInterval = manager.DefaultSyncInterval
		}
		syncRetryBackoff, err := parseSyncRetryBackoffConfig(c.Agent.Experimental.SyncRetryBackoff, syncInterval)
		if err != nil {
			return nil, err
		}
		ac.SyncRetryBackoff = syncRetryBackoff
		logger.Warn("The use of 'sync_retry_backoff' is experimental")
	}

	if c.Agent.Experimental.RPCTimeout != "" {
		timeout, err := time.ParseDuration(c.Agent.Experimental.RPCTimeout)
		if err != nil {
			return nil, fmt.Errorf("could not parse rpc_timeout: %w", err)
		}
		if timeout <= 0 {
			return nil, fmt.Errorf("rpc_timeout (%s) must be greater than 0", timeout)
		}
		client.SetRPCTimeout(timeout)
		logger.Warn("The use of 'rpc_timeout' is experimental")
	}

	if c.Agent.Experimental.MaxBundleWorkers != 0 {
		if c.Agent.Experimental.MaxBundleWorkers < 1 {
			return nil, fmt.Errorf("max_bundle_workers (%d) must be greater than 0", c.Agent.Experimental.MaxBundleWorkers)
		}
		client.SetMaxBundleWorkers(c.Agent.Experimental.MaxBundleWorkers)
		logger.Warn("The use of 'max_bundle_workers' is experimental")
	}

	if c.Agent.X509SVIDCacheMaxSize < 0 {
		return nil, errors.New("x509_svid_cache_max_size should not be negative")
	}
	ac.X509SVIDCacheMaxSize = c.Agent.X509SVIDCacheMaxSize

	if c.Agent.JWTSVIDCacheMaxSize < 0 {
		return nil, errors.New("jwt_svid_cache_max_size should not be negative")
	}
	ac.JWTSVIDCacheMaxSize = c.Agent.JWTSVIDCacheMaxSize

	if c.Agent.Experimental.WITSVIDCacheMaxSize < 0 {
		return nil, errors.New("experimental.wit_svid_cache_max_size should not be negative")
	}
	ac.WITSVIDCacheMaxSize = c.Agent.Experimental.WITSVIDCacheMaxSize

	ac.EnableWITSVIDs = c.Agent.Experimental.EnableWITSVIDs

	td, err := common_cli.ParseTrustDomain(c.Agent.TrustDomain, logger)
	if err != nil {
		return nil, err
	}
	ac.TrustDomain = td

	ac.AllowPIDFDUIDGIDMismatch = c.Agent.AllowPIDFDUIDGIDMismatch
	ac.DisableWorkloadAPI = c.Agent.DisableWorkloadAPI
	ac.DisableSDSAPI = c.Agent.DisableSDSAPI
	if c.Agent.endpointEnabled() {
		addr, err := c.Agent.getAddr()
		if err != nil {
			return nil, err
		}
		ac.BindAddress = addr
	}

	if c.Agent.hasAdminAddr() {
		adminAddr, err := c.Agent.getAdminAddr()
		if err != nil {
			return nil, err
		}
		ac.AdminBindAddress = adminAddr
	}

	// Handle join token - read from file if specified
	if c.Agent.JoinTokenFile != "" {
		tokenBytes, err := os.ReadFile(c.Agent.JoinTokenFile)
		if err != nil {
			return nil, fmt.Errorf("unable to read join token file %q: %w", c.Agent.JoinTokenFile, err)
		}
		joinToken := strings.TrimSpace(string(tokenBytes))
		if joinToken == "" {
			return nil, errors.New("join token file is empty")
		}
		ac.JoinToken = joinToken
	} else {
		ac.JoinToken = c.Agent.JoinToken
	}
	ac.DataDir = c.Agent.DataDir
	ac.DefaultSVIDName = c.Agent.SDS.DefaultSVIDName
	ac.DefaultBundleName = c.Agent.SDS.DefaultBundleName
	ac.DefaultAllBundlesName = c.Agent.SDS.DefaultAllBundlesName
	if ac.DefaultAllBundlesName == ac.DefaultBundleName {
		logger.Warn(`The "default_bundle_name" and "default_all_bundles_name" configurables have the same value. "default_all_bundles_name" will be ignored. Please configure distinct values or use the defaults. This will be a configuration error in a future release.`)
	}
	ac.DisableSPIFFECertValidation = c.Agent.SDS.DisableSPIFFECertValidation

	ts := &trustbundlesources.Config{
		InsecureBootstrap:            c.Agent.InsecureBootstrap,
		TrustBundleFormat:            c.Agent.TrustBundleFormat,
		TrustBundlePath:              c.Agent.TrustBundlePath,
		TrustBundleURL:               c.Agent.TrustBundleURL,
		TrustBundleUnixSocket:        c.Agent.TrustBundleUnixSocket,
		TrustBundleSpiffeWorkloadAPI: c.Agent.TrustBundleSpiffeWorkloadAPI,
		TrustDomain:                  c.Agent.TrustDomain,
		ServerAddress:                c.Agent.ServerAddress,
		ServerPort:                   c.Agent.ServerPort,
	}

	ac.TrustBundleSources = trustbundlesources.New(ts, ac.Log.WithField("Logger", "TrustBundleSources"))

	ac.SVIDKeyType = keymanager.ECP384
	if c.Agent.AgentSVIDKeyType != "" {
		ac.SVIDKeyType, err = keymanager.KeyTypeFromString(c.Agent.AgentSVIDKeyType)
		if err != nil {
			return nil, err
		}
	}

	ac.WorkloadKeyType = workloadkey.ECP384
	if c.Agent.WorkloadX509SVIDKeyType != "" {
		ac.WorkloadKeyType, err = workloadkey.KeyTypeFromString(c.Agent.WorkloadX509SVIDKeyType)
		if err != nil {
			return nil, err
		}
	}

	ac.ProfilingEnabled = c.Agent.ProfilingEnabled
	ac.ProfilingPort = c.Agent.ProfilingPort
	ac.ProfilingFreq = c.Agent.ProfilingFreq
	ac.ProfilingNames = c.Agent.ProfilingNames

	ac.LogSelectors = c.Agent.LogSelectors
	ac.AllowedForeignJWTClaims = c.Agent.AllowedForeignJWTClaims

	var pluginConfigs catalog.PluginConfigs
	if c.ConfigFormat == catalog.ConfigFormatYAML {
		logger.Warn("YAML configuration support is experimental and may change in future versions")
		pluginConfigs, err = catalog.PluginConfigsFromYAML(c.PluginsRaw)
	} else {
		pluginConfigs, err = catalog.PluginConfigsFromHCLNode(c.Plugins)
	}
	if err != nil {
		return nil, err
	}
	ac.PluginConfigs = pluginConfigs

	ac.Telemetry = c.Telemetry
	if err := c.HealthChecks.ParseCheckInterval(); err != nil {
		return nil, err
	}
	if err := c.HealthChecks.Validate(); err != nil {
		return nil, err
	}
	ac.HealthChecks = c.HealthChecks

	if !allowUnknownConfig {
		if err := checkForUnknownConfig(c, logger); err != nil {
			return nil, err
		}
	}

	ac.AllowUnauthenticatedVerifiers = c.Agent.AllowUnauthenticatedVerifiers

	for _, authorizedDelegate := range c.Agent.AuthorizedDelegates {
		if _, err := idutil.MemberFromString(ac.TrustDomain, authorizedDelegate); err != nil {
			return nil, fmt.Errorf("error validating authorized delegate: %w", err)
		}
	}

	ac.AuthorizedDelegates = c.Agent.AuthorizedDelegates

	if c.Agent.Experimental.Broker != nil {
		bindAddrs, err := c.Agent.brokerBindAddrs()
		if err != nil {
			return nil, err
		}
		// Pass 1: validate every entry has a non-empty, unique ID. Doing
		// this first means subsequent errors can reference brokers by ID
		// instead of slice index — which is more helpful to operators
		// since they wrote the IDs themselves.
		seen := make(map[string]struct{}, len(c.Agent.Experimental.Broker.Brokers))
		for i, b := range c.Agent.Experimental.Broker.Brokers {
			if b.ID == "" {
				return nil, fmt.Errorf("experimental.broker.brokers[%d].id: must be specified", i)
			}
			if _, dup := seen[b.ID]; dup {
				return nil, fmt.Errorf("experimental.broker.brokers[%s].id: duplicate broker id", b.ID)
			}
			seen[b.ID] = struct{}{}
		}

		// Pass 2: per-broker field validation. ID is referenced in error
		// messages now that we know it's set and unique.
		brokers := make([]broker.Broker, 0, len(c.Agent.Experimental.Broker.Brokers))
		for _, b := range c.Agent.Experimental.Broker.Brokers {
			if _, err := spiffeid.FromString(b.ID); err != nil {
				return nil, fmt.Errorf("experimental.broker.brokers[%s].id: %w", b.ID, err)
			}
			allowedReferenceTypes, err := brokerAllowedReferenceTypesFromHCL(b.ID, b.AllowedReferenceTypes)
			if err != nil {
				return nil, err
			}
			selectorAssertion, err := brokerSelectorAssertionFromHCL(b.ID, b.SelectorAssertion, allowedReferenceTypes)
			if err != nil {
				return nil, err
			}
			brokers = append(brokers, broker.Broker{
				ID:                    b.ID,
				AllowedReferenceTypes: allowedReferenceTypes,
				SelectorAssertion:     selectorAssertion,
			})
		}
		reattestInterval, err := brokerReattestIntervalFromHCL(c.Agent.Experimental.Broker.ReattestInterval)
		if err != nil {
			return nil, err
		}
		reattestJitter, err := brokerReattestJitterFromHCL(c.Agent.Experimental.Broker.ReattestJitter)
		if err != nil {
			return nil, err
		}
		ac.Broker = agent.BrokerConfig{
			BindAddresses:    bindAddrs,
			Brokers:          brokers,
			ReattestInterval: reattestInterval,
			ReattestJitter:   reattestJitter,
		}
	}

	if c.Agent.AvailabilityTarget != "" {
		t, err := time.ParseDuration(c.Agent.AvailabilityTarget)
		if err != nil {
			return nil, fmt.Errorf("unable to parse availability_target: %w", err)
		}
		if t < minimumAvailabilityTarget {
			return nil, fmt.Errorf("availability_target must be at least %s", minimumAvailabilityTarget.String())
		}
		ac.AvailabilityTarget = t
	}

	tlsPolicyLogger := log.NewHCLogAdapter(logger, "tlspolicy")

	ac.TLSPolicy, err = tlspolicy.NewPolicy(c.Agent.Experimental.RequirePQKEM, c.Agent.TLSConfig, tlsPolicyLogger)
	if err != nil {
		return nil, fmt.Errorf("unable to parse configured TLS configuration: %w", err)
	}

	tlspolicy.LogPolicy(ac.TLSPolicy, tlsPolicyLogger)

	intVal := func(p *int) int {
		if p == nil {
			return 0
		}
		return *p
	}
	ac.WorkloadAPIRateLimit = agent.WorkloadAPIRateLimitConfig{
		FetchX509SVID:    intVal(c.Agent.Experimental.RateLimit.FetchX509SVID),
		FetchJWTSVID:     intVal(c.Agent.Experimental.RateLimit.FetchJWTSVID),
		FetchX509Bundles: intVal(c.Agent.Experimental.RateLimit.FetchX509Bundles),
		FetchJWTBundles:  intVal(c.Agent.Experimental.RateLimit.FetchJWTBundles),
		FetchWITSVID:     intVal(c.Agent.Experimental.RateLimit.FetchWITSVID),
		FetchWITBundles:  intVal(c.Agent.Experimental.RateLimit.FetchWITBundles),
		StreamSecrets:    intVal(c.Agent.Experimental.RateLimit.StreamSecrets),
		FetchSecrets:     intVal(c.Agent.Experimental.RateLimit.FetchSecrets),
	}
	if ac.WorkloadAPIRateLimit.FetchX509SVID < 0 {
		return nil, errors.New("experimental.ratelimit.fetch_x509_svid must not be negative")
	}
	if ac.WorkloadAPIRateLimit.FetchJWTSVID < 0 {
		return nil, errors.New("experimental.ratelimit.fetch_jwt_svid must not be negative")
	}
	if ac.WorkloadAPIRateLimit.FetchX509Bundles < 0 {
		return nil, errors.New("experimental.ratelimit.fetch_x509_bundles must not be negative")
	}
	if ac.WorkloadAPIRateLimit.FetchJWTBundles < 0 {
		return nil, errors.New("experimental.ratelimit.fetch_jwt_bundles must not be negative")
	}
	if ac.WorkloadAPIRateLimit.FetchWITSVID < 0 {
		return nil, errors.New("experimental.ratelimit.fetch_wit_svid must not be negative")
	}
	if ac.WorkloadAPIRateLimit.FetchWITBundles < 0 {
		return nil, errors.New("experimental.ratelimit.fetch_wit_bundles must not be negative")
	}
	if ac.WorkloadAPIRateLimit.StreamSecrets < 0 {
		return nil, errors.New("experimental.ratelimit.stream_secrets must not be negative")
	}
	if ac.WorkloadAPIRateLimit.FetchSecrets < 0 {
		return nil, errors.New("experimental.ratelimit.fetch_secrets must not be negative")
	}

	if cmp.Diff(experimentalConfig{}, c.Agent.Experimental) != "" {
		logger.Warn("Experimental features have been enabled. Please see doc/upgrading.md for upgrade and compatibility considerations for experimental features.")
	}

	for _, f := range c.Agent.Experimental.Flags {
		logger.Warnf("Developer feature flag %q has been enabled", f)
	}

	return ac, nil
}

func validateConfig(c *Config) error {
	if c.ConfigFormat == catalog.ConfigFormatYAML && (c.Agent == nil || !c.Agent.Experimental.EnableYAMLConfig) {
		return errors.New("YAML configuration is experimental: set experimental.enable_yaml_config to true to use it")
	}

	if c.Plugins == nil && c.PluginsRaw == nil {
		return errors.New("plugins section must be configured")
	}

	return c.Agent.validate()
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

	if a := c.Agent; a != nil && len(a.UnusedKeyPositions) != 0 {
		detectedUnknown("agent", a.UnusedKeyPositions)
	}

	if a := c.Agent; a != nil && a.LogFileRotation != nil && len(a.LogFileRotation.UnusedKeyPositions) != 0 {
		detectedUnknown("log_file_rotation", a.LogFileRotation.UnusedKeyPositions)
	}

	if a := c.Agent; a != nil && a.Experimental.SyncRetryBackoff != nil && len(a.Experimental.SyncRetryBackoff.UnusedKeyPositions) != 0 {
		detectedUnknown("experimental.sync_retry_backoff", a.Experimental.SyncRetryBackoff.UnusedKeyPositions)
	}

	if a := c.Agent; a != nil && a.Experimental.Broker != nil {
		if len(a.Experimental.Broker.UnusedKeyPositions) != 0 {
			detectedUnknown("experimental.broker", a.Experimental.Broker.UnusedKeyPositions)
		}
		for i, b := range a.Experimental.Broker.Brokers {
			if len(b.UnusedKeyPositions) != 0 {
				detectedUnknown(fmt.Sprintf("experimental.broker.brokers[%d]", i), b.UnusedKeyPositions)
			}
			for j, allowed := range b.AllowedReferenceTypes {
				if len(allowed.UnusedKeyPositions) != 0 {
					detectedUnknown(fmt.Sprintf("experimental.broker.brokers[%d].allowed_reference_types[%d]", i, j), allowed.UnusedKeyPositions)
				}
			}
			if sa := b.SelectorAssertion; sa != nil && len(sa.UnusedKeyPositions) != 0 {
				detectedUnknown(fmt.Sprintf("experimental.broker.brokers[%d].selector_assertion", i), sa.UnusedKeyPositions)
			}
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

	if a := c.Agent; a != nil && len(a.Experimental.RateLimit.UnusedKeyPositions) != 0 {
		detectedUnknown("ratelimit", a.Experimental.RateLimit.UnusedKeyPositions)
	}

	return err
}

func defaultConfig() *Config {
	c := &Config{
		Agent: &agentConfig{
			DataDir:           defaultDataDir,
			LogLevel:          defaultLogLevel,
			LogFormat:         log.DefaultFormat,
			TrustBundleFormat: trustbundlesources.BundleFormatPEM,
			SDS: sdsConfig{
				DefaultBundleName:           defaultDefaultBundleName,
				DefaultSVIDName:             defaultDefaultSVIDName,
				DefaultAllBundlesName:       defaultDefaultAllBundlesName,
				DisableSPIFFECertValidation: defaultDisableSPIFFECertValidation,
			},
		},
	}
	c.Agent.setPlatformDefaults()

	return c
}
