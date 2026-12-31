package run

import (
	"crypto/tls"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/spire/pkg/agent"
	agentbroker "github.com/spiffe/spire/pkg/agent/broker"
	"github.com/spiffe/spire/pkg/agent/client"
	"github.com/spiffe/spire/pkg/agent/manager"
	"github.com/spiffe/spire/pkg/agent/plugin/keymanager"
	"github.com/spiffe/spire/pkg/agent/workloadkey"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/common/log"
	"github.com/spiffe/spire/pkg/common/tlspolicy"
	"github.com/spiffe/spire/test/configtest"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/spiffe/spire/test/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mergeInputCase struct {
	msg       string
	fileInput func(*Config)
	cliInput  func(*agentConfig)
	test      func(*testing.T, *Config)
}

type newAgentConfigCase struct {
	msg                string
	expectError        bool
	requireErrorPrefix string
	env                map[string]string
	input              func(*Config)
	logOptions         func(t *testing.T) []log.Option
	test               func(*testing.T, *agent.Config)
}

func TestParseFile_YAML(t *testing.T) {
	for _, name := range []string{"agent_good_posix", "agent_yaml_parity"} {
		t.Run(name, func(t *testing.T) {
			hclConf, err := ParseFile("../../../../test/fixture/config/"+name+".conf", false)
			require.NoError(t, err)
			yamlConf, err := ParseFile("../../../../test/fixture/config/"+name+".yaml", false)
			require.NoError(t, err)
			require.NotNil(t, yamlConf.PluginsRaw)
			require.Empty(t, yamlConf.YAMLUnknownKeys)
			hclConf.ConfigFormat = catalog.ConfigFormatYAML
			hclConf.Agent.Experimental.EnableYAMLConfig = true
			configtest.RequireYAMLParity(t, hclConf, yamlConf, hclConf.Plugins, yamlConf.PluginsRaw, nil)
		})
	}
}

func TestAllowPIDFDUIDGIDMismatch(t *testing.T) {
	for _, tc := range []struct {
		name           string
		filename, file string
		args           []string
		want           bool
	}{
		{name: "default"},
		{name: "HCL", filename: "agent.conf", file: "agent { allow_pidfd_uid_gid_mismatch = true }", want: true},
		{name: "YAML", filename: "agent.yaml", file: "agent:\n  allow_pidfd_uid_gid_mismatch: true\n", want: true},
		{name: "CLI", args: []string{"-allowPIDFDUIDGIDMismatch"}, want: true},
		{name: "CLI overrides file", filename: "agent.conf", file: "agent { allow_pidfd_uid_gid_mismatch = true }", args: []string{"-allowPIDFDUIDGIDMismatch=false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := defaultValidConfig()
			if tc.file != "" {
				path := filepath.Join(t.TempDir(), tc.filename)
				require.NoError(t, os.WriteFile(path, []byte(tc.file), 0o600))
				parsed, err := ParseFile(path, false)
				require.NoError(t, err)
				input.Agent.AllowPIDFDUIDGIDMismatch = parsed.Agent.AllowPIDFDUIDGIDMismatch
			}
			cli, err := parseFlags("run", tc.args, io.Discard)
			require.NoError(t, err)
			merged, err := mergeInput(input, cli)
			require.NoError(t, err)
			config, err := NewAgentConfig(merged, nil, false)
			require.NoError(t, err)
			require.Equal(t, tc.want, config.AllowPIDFDUIDGIDMismatch)
		})
	}
}

func TestParseFile_YAMLUnknownKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("agent:\n  trustDomain: example.org\n"), 0o600))
	c, err := ParseFile(path, false)
	require.NoError(t, err)
	require.Equal(t, []string{"trustDomain (line 2)"}, c.YAMLUnknownKeys)

	log, _ := test.NewNullLogger()
	require.EqualError(t, checkForUnknownConfig(c, log), "unknown configuration detected")
}

func TestParseFile_YAMLExpandEnv(t *testing.T) {
	t.Setenv("TEST_YAML_TRUST_DOMAIN", "example.org")
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("agent:\n  trust_domain: $TEST_YAML_TRUST_DOMAIN\n"), 0o600))
	c, err := ParseFile(path, true)
	require.NoError(t, err)
	require.Equal(t, "example.org", c.Agent.TrustDomain)
}

func TestValidateConfig_YAMLRequiresExperimentalFlag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("agent:\n  trust_domain: example.org\nplugins:\n  KeyManager:\n    memory: {}\n"), 0o600))
	c, err := ParseFile(path, false)
	require.NoError(t, err)
	require.EqualError(t, validateConfig(c), "YAML configuration is experimental: set experimental.enable_yaml_config to true to use it")
}

func TestValidateConfig_YAMLWithoutPlugins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("agent:\n  data_dir: /tmp\n  server_address: localhost\n  server_port: 8081\n  trust_domain: example.org\n  trust_bundle_path: bundle.pem\n  experimental:\n    enable_yaml_config: true\n"), 0o600))
	c, err := ParseFile(path, false)
	require.NoError(t, err)
	require.EqualError(t, validateConfig(c), "plugins section must be configured")
}

func TestMergeInput(t *testing.T) {
	cases := []mergeInputCase{
		{
			msg: "data_dir should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.DataDir = "foo"
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.DataDir)
			},
		},
		{
			msg:       "data_dir should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliInput: func(c *agentConfig) {
				c.DataDir = "foo"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.DataDir)
			},
		},
		{
			msg: "data_dir specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Agent.DataDir = "foo"
			},
			cliInput: func(c *agentConfig) {
				c.DataDir = "bar"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "bar", c.Agent.DataDir)
			},
		},
		{
			msg:       "default_svid_name have a default value of default",
			fileInput: func(c *Config) {},
			cliInput:  func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "default", c.Agent.SDS.DefaultSVIDName)
			},
		},
		{
			msg: "default_svid_name should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.SDS = sdsConfig{
					DefaultSVIDName: "foo",
				}
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.SDS.DefaultSVIDName)
			},
		},
		{
			msg:       "default_bundle_name should default value of ROOTCA",
			fileInput: func(c *Config) {},
			cliInput:  func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "ROOTCA", c.Agent.SDS.DefaultBundleName)
			},
		},
		{
			msg: "default_bundle_name should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.SDS = sdsConfig{
					DefaultBundleName: "foo",
				}
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.SDS.DefaultBundleName)
			},
		},
		{
			msg:       "default_all_bundles_name should default value of ALL",
			fileInput: func(c *Config) {},
			cliInput:  func(ac *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "ALL", c.Agent.SDS.DefaultAllBundlesName)
			},
		},
		{
			msg: "default_all_bundles_name should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.SDS = sdsConfig{
					DefaultAllBundlesName: "foo",
				}
			},
			cliInput: func(ac *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.SDS.DefaultAllBundlesName)
			},
		},
		{
			msg:       "disable_spiffe_cert_validation should default value of false",
			fileInput: func(c *Config) {},
			cliInput:  func(ac *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.False(t, c.Agent.SDS.DisableSPIFFECertValidation)
			},
		},
		{
			msg: "disable_spiffe_cert_validation should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.SDS = sdsConfig{
					DisableSPIFFECertValidation: true,
				}
			},
			cliInput: func(ac *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Agent.SDS.DisableSPIFFECertValidation)
			},
		},
		{
			msg: "insecure_bootstrap should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.InsecureBootstrap = true
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Agent.InsecureBootstrap)
			},
		},
		{
			msg: "join_token should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.JoinToken = "foo"
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.JoinToken)
			},
		},
		{
			msg:       "join_token should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliInput: func(c *agentConfig) {
				c.JoinToken = "foo"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.JoinToken)
			},
		},
		{
			msg: "join_token specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Agent.JoinToken = "foo"
			},
			cliInput: func(c *agentConfig) {
				c.JoinToken = "bar"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "bar", c.Agent.JoinToken)
			},
		},
		{
			msg: "join_token_file should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.JoinTokenFile = "foo"
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.JoinTokenFile)
			},
		},
		{
			msg:       "join_token_file should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliInput: func(c *agentConfig) {
				c.JoinTokenFile = "foo"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.JoinTokenFile)
			},
		},
		{
			msg: "join_token_file specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Agent.JoinTokenFile = "foo"
			},
			cliInput: func(c *agentConfig) {
				c.JoinTokenFile = "bar"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "bar", c.Agent.JoinTokenFile)
			},
		},
		{
			msg: "log_file should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.LogFile = "foo"
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.LogFile)
			},
		},
		{
			msg:       "log_file should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliInput: func(c *agentConfig) {
				c.LogFile = "foo"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.LogFile)
			},
		},
		{
			msg: "log_file specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Agent.LogFile = "foo"
			},
			cliInput: func(c *agentConfig) {
				c.LogFile = "bar"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "bar", c.Agent.LogFile)
			},
		},
		{
			msg:       "log_format should default to log.DefaultFormat if not set",
			fileInput: func(c *Config) {},
			cliInput:  func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, log.DefaultFormat, c.Agent.LogFormat)
			},
		},
		{
			msg: "log_format should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.LogFormat = "JSON"
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "JSON", c.Agent.LogFormat)
			},
		},
		{
			msg:       "log_format should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliInput: func(c *agentConfig) {
				c.LogFormat = "JSON"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "JSON", c.Agent.LogFormat)
			},
		},
		{
			msg: "log_format specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Agent.LogFormat = "TEXT"
			},
			cliInput: func(c *agentConfig) {
				c.LogFormat = "JSON"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "JSON", c.Agent.LogFormat)
			},
		},
		{
			msg:       "log_level should default to INFO if not set",
			fileInput: func(c *Config) {},
			cliInput:  func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "INFO", c.Agent.LogLevel)
			},
		},
		{
			msg:       "log_selectors should default to empty if not set",
			fileInput: func(c *Config) {},
			cliInput:  func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Empty(t, c.Agent.LogSelectors)
			},
		},
		{
			msg: "log_selectors should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.LogSelectors = []string{"k8s:ns", "unix:user"}
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, []string{"k8s:ns", "unix:user"}, c.Agent.LogSelectors)
			},
		},
		{
			msg: "log_level should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.LogLevel = "DEBUG"
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "DEBUG", c.Agent.LogLevel)
			},
		},
		{
			msg:       "log_level should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliInput: func(c *agentConfig) {
				c.LogLevel = "DEBUG"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "DEBUG", c.Agent.LogLevel)
			},
		},
		{
			msg: "log_level specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Agent.LogLevel = "WARN"
			},
			cliInput: func(c *agentConfig) {
				c.LogLevel = "DEBUG"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "DEBUG", c.Agent.LogLevel)
			},
		},
		{
			msg:       "log_source_location should default to false if not set",
			fileInput: func(c *Config) {},
			cliInput:  func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.False(t, c.Agent.LogSourceLocation)
			},
		},
		{
			msg: "log_source_location should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.LogSourceLocation = true
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Agent.LogSourceLocation)
			},
		},
		{
			msg:       "log_source_location should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliInput: func(c *agentConfig) {
				c.LogSourceLocation = true
			},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Agent.LogSourceLocation)
			},
		},
		{
			msg: "log_source_location specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Agent.LogSourceLocation = false
			},
			cliInput: func(c *agentConfig) {
				c.LogSourceLocation = true
			},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Agent.LogSourceLocation)
			},
		},
		{
			msg:       "server_address should not have a default value",
			fileInput: func(c *Config) {},
			cliInput:  func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Empty(t, c.Agent.ServerAddress)
			},
		},
		{
			msg: "server_address should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.ServerAddress = "10.0.0.1"
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "10.0.0.1", c.Agent.ServerAddress)
			},
		},
		{
			msg:       "server_address should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliInput: func(c *agentConfig) {
				c.ServerAddress = "10.0.0.1"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "10.0.0.1", c.Agent.ServerAddress)
			},
		},
		{
			msg: "server_address specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Agent.ServerAddress = "10.0.0.1"
			},
			cliInput: func(c *agentConfig) {
				c.ServerAddress = "10.0.0.2"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "10.0.0.2", c.Agent.ServerAddress)
			},
		},
		{
			msg: "server_port should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.ServerPort = 1337
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, 1337, c.Agent.ServerPort)
			},
		},
		{
			msg:       "server_port should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliInput: func(c *agentConfig) {
				c.ServerPort = 1337
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, 1337, c.Agent.ServerPort)
			},
		},
		{
			msg: "server_port specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Agent.ServerPort = 1336
			},
			cliInput: func(c *agentConfig) {
				c.ServerPort = 1337
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, 1337, c.Agent.ServerPort)
			},
		},
		{
			msg: "trust_bundle_path should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.TrustBundlePath = "foo"
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.TrustBundlePath)
			},
		},
		{
			msg: "trust_bundle_url should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.TrustBundleURL = "foo"
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.TrustBundleURL)
			},
		},
		{
			msg:       "trust_bundle_path should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliInput: func(c *agentConfig) {
				c.TrustBundlePath = "foo"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.TrustBundlePath)
			},
		},
		{
			msg: "trust_bundle_path specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Agent.TrustBundlePath = "foo"
			},
			cliInput: func(c *agentConfig) {
				c.TrustBundlePath = "bar"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "bar", c.Agent.TrustBundlePath)
			},
		},
		{
			msg:       "trust_domain should not have a default value",
			fileInput: func(c *Config) {},
			cliInput:  func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Empty(t, c.Agent.TrustDomain)
			},
		},
		{
			msg: "trust_domain should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.TrustDomain = "foo"
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.TrustDomain)
			},
		},
		{
			// TODO: should it really?
			msg:       "trust_domain should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliInput: func(c *agentConfig) {
				c.TrustDomain = "foo"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Agent.TrustDomain)
			},
		},
		{
			msg: "trust_domain specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Agent.TrustDomain = "foo"
			},
			cliInput: func(c *agentConfig) {
				c.TrustDomain = "bar"
			},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "bar", c.Agent.TrustDomain)
			},
		},
		{
			msg:       "disable_workload_api should default to false",
			fileInput: func(c *Config) {},
			cliInput:  func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.False(t, c.Agent.DisableWorkloadAPI)
			},
		},
		{
			msg: "disable_workload_api should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.DisableWorkloadAPI = true
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Agent.DisableWorkloadAPI)
			},
		},
		{
			msg:       "disable_workload_api should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliInput: func(c *agentConfig) {
				c.DisableWorkloadAPI = true
			},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Agent.DisableWorkloadAPI)
			},
		},
		{
			msg:       "disable_sds_api should default to false",
			fileInput: func(c *Config) {},
			cliInput:  func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.False(t, c.Agent.DisableSDSAPI)
			},
		},
		{
			msg: "disable_sds_api should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.DisableSDSAPI = true
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Agent.DisableSDSAPI)
			},
		},
		{
			msg:       "disable_sds_api should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliInput: func(c *agentConfig) {
				c.DisableSDSAPI = true
			},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Agent.DisableSDSAPI)
			},
		},
		{
			msg: "require_pq_kem should be configurable by file",
			fileInput: func(c *Config) {
				c.Agent.Experimental.RequirePQKEM = true
			},
			cliInput: func(c *agentConfig) {},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Agent.Experimental.RequirePQKEM)
			},
		},
	}
	cases = append(cases, mergeInputCasesOS()...)

	for _, testCase := range cases {
		fileInput := &Config{Agent: &agentConfig{}}
		cliInput := &agentConfig{}

		testCase.fileInput(fileInput)
		testCase.cliInput(cliInput)

		t.Run(testCase.msg, func(t *testing.T) {
			i, err := mergeInput(fileInput, cliInput)
			require.NoError(t, err)

			testCase.test(t, i)
		})
	}
}

var localXDSBootstrapEnv = map[string]string{
	"GRPC_XDS_BOOTSTRAP":        "",
	"GRPC_XDS_BOOTSTRAP_CONFIG": `{"xds_servers":[{"server_uri":"localhost:18000","channel_creds":[{"type":"insecure"}]}]}`,
}

func TestNewAgentConfig(t *testing.T) {
	cases := []newAgentConfigCase{
		{
			msg: "server_address and server_port should be correctly parsed",
			input: func(c *Config) {
				c.Agent.ServerAddress = "192.168.1.1"
				c.Agent.ServerPort = 1337
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, "dns:///192.168.1.1:1337", c.ServerAddress)
			},
		},
		{
			msg: "use_xds produces an xds target from server_address",
			env: localXDSBootstrapEnv,
			input: func(c *Config) {
				c.Agent.ServerAddress = "spire-server"
				c.Agent.ServerPort = 0
				c.Agent.Experimental.UseXDS = true
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, "xds:///spire-server", c.ServerAddress)
			},
		},
		{
			msg: "use_xds rejects server_port",
			env: localXDSBootstrapEnv,
			input: func(c *Config) {
				c.Agent.ServerAddress = "spire-server"
				c.Agent.ServerPort = 1337
				c.Agent.Experimental.UseXDS = true
			},
			expectError:        true,
			requireErrorPrefix: "server_port cannot be used with use_xds",
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "use_xds rejects server_address gRPC would truncate",
			env: localXDSBootstrapEnv,
			input: func(c *Config) {
				c.Agent.ServerAddress = "spire-server?x=1"
				c.Agent.ServerPort = 0
				c.Agent.Experimental.UseXDS = true
			},
			expectError:        true,
			requireErrorPrefix: "invalid server_address: invalid xDS listener name",
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "use_xds rejects server_load_balancing_config",
			env: localXDSBootstrapEnv,
			input: func(c *Config) {
				c.Agent.ServerAddress = "spire-server"
				c.Agent.ServerPort = 0
				c.Agent.Experimental.UseXDS = true
				c.Agent.Experimental.ServerLoadBalancingConfig = `[ { "pick_first": {} } ]`
			},
			expectError:        true,
			requireErrorPrefix: "server_load_balancing_config cannot be used with use_xds",
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "use_xds rejects insecure remote xDS server",
			env: map[string]string{
				"GRPC_XDS_BOOTSTRAP":        "",
				"GRPC_XDS_BOOTSTRAP_CONFIG": `{"xds_servers":[{"server_uri":"xds.example.org:18000","channel_creds":[{"type":"insecure"}]}]}`,
			},
			input: func(c *Config) {
				c.Agent.ServerAddress = "spire-server"
				c.Agent.ServerPort = 0
				c.Agent.Experimental.UseXDS = true
			},
			expectError:        true,
			requireErrorPrefix: "invalid xDS configuration:",
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "trust_domain should be correctly parsed",
			input: func(c *Config) {
				c.Agent.TrustDomain = "foo"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, "spiffe://foo", c.TrustDomain.IDString())
			},
		},
		{
			msg:         "invalid trust_domain should return an error",
			expectError: true,
			input: func(c *Config) {
				c.Agent.TrustDomain = "i'm invalid"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "insecure_bootstrap should be correctly set to false",
			input: func(c *Config) {
				c.Agent.InsecureBootstrap = false
			},
			test: func(t *testing.T, c *agent.Config) {
				require.False(t, c.TrustBundleSources.GetInsecureBootstrap())
			},
		},
		{
			msg: "insecure_bootstrap should be correctly set to true",
			input: func(c *Config) {
				// in this case, remove trust_bundle_path provided by defaultValidConfig()
				// because trust_bundle_path and insecure_bootstrap cannot be set at the same time
				c.Agent.TrustBundlePath = ""
				c.Agent.InsecureBootstrap = true
			},
			test: func(t *testing.T, c *agent.Config) {
				require.True(t, c.TrustBundleSources.GetInsecureBootstrap())
			},
		},
		{
			msg: "join_token should be correctly configured",
			input: func(c *Config) {
				c.Agent.JoinToken = "foo"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, "foo", c.JoinToken)
			},
		},
		{
			msg:                "join_token and join_token_file cannot both be set",
			expectError:        true,
			requireErrorPrefix: "only one of join_token or join_token_file can be specified, not both",
			input: func(c *Config) {
				c.Agent.JoinToken = "token-value"
				c.Agent.JoinTokenFile = "/path/to/token"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "join_token_file with non-existent file should error",
			expectError:        true,
			requireErrorPrefix: "unable to read join token file",
			input: func(c *Config) {
				c.Agent.JoinTokenFile = "/non/existent/file"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "data_dir should be correctly configured",
			input: func(c *Config) {
				c.Agent.DataDir = "foo"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, "foo", c.DataDir)
			},
		},
		{
			msg: "logger gets set correctly",
			input: func(c *Config) {
				c.Agent.LogLevel = "WARN"
				c.Agent.LogFormat = "TEXT"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.NotNil(t, c.Log)

				l := c.Log.(*log.Logger)
				require.Equal(t, logrus.WarnLevel, l.Level)
				require.IsType(t, &logrus.TextFormatter{}, l.Formatter)
			},
		},
		{
			msg: "log_level and log_format are case insensitive",
			input: func(c *Config) {
				c.Agent.LogLevel = "wArN"
				c.Agent.LogFormat = "TeXt"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.NotNil(t, c.Log)

				l := c.Log.(*log.Logger)
				require.Equal(t, logrus.WarnLevel, l.Level)
				require.IsType(t, &logrus.TextFormatter{}, l.Formatter)
			},
		},
		{
			msg:                "trust_bundle_path and trust_bundle_url cannot both be set",
			expectError:        true,
			requireErrorPrefix: "only one of trust_bundle_url or trust_bundle_path can be specified, not both",
			input: func(c *Config) {
				c.Agent.TrustBundlePath = "foo"
				c.Agent.TrustBundleURL = "foo2"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "insecure_bootstrap and trust_bundle_path cannot both be set",
			expectError:        true,
			requireErrorPrefix: "only one of insecure_bootstrap or trust_bundle_path can be specified, not both",
			input: func(c *Config) {
				c.Agent.TrustBundlePath = "foo"
				c.Agent.InsecureBootstrap = true
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "insecure_bootstrap and trust_bundle_url cannot both be set",
			expectError:        true,
			requireErrorPrefix: "only one of insecure_bootstrap or trust_bundle_url can be specified, not both",
			input: func(c *Config) {
				// in this case, remove trust_bundle_path provided by defaultValidConfig()
				c.Agent.TrustBundlePath = ""
				c.Agent.TrustBundleURL = "foo"
				c.Agent.InsecureBootstrap = true
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "insecure_bootstrap, trust_bundle_url, trust_bundle_path cannot be set at the same time",
			expectError:        true,
			requireErrorPrefix: "only one of insecure_bootstrap, trust_bundle_url, or trust_bundle_path can be specified, not the three options",
			input: func(c *Config) {
				c.Agent.TrustBundlePath = "bar"
				c.Agent.TrustBundleURL = "foo"
				c.Agent.InsecureBootstrap = true
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "trust_bundle_path, trust_bundle_url, or trust_bundle_spiffe_workload_api must be configured unless insecure_bootstrap is set",
			expectError:        true,
			requireErrorPrefix: "trust_bundle_path, trust_bundle_url, or trust_bundle_spiffe_workload_api must be configured unless insecure_bootstrap is set",
			input: func(c *Config) {
				// in this case, remove trust_bundle_path provided by defaultValidConfig()
				c.Agent.TrustBundlePath = ""
				c.Agent.TrustBundleURL = ""
				c.Agent.InsecureBootstrap = false
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "insecure_bootstrap and trust_bundle_spiffe_workload_api cannot both be set",
			expectError:        true,
			requireErrorPrefix: "only one of insecure_bootstrap or trust_bundle_spiffe_workload_api can be specified, not both",
			input: func(c *Config) {
				// remove trust_bundle_path provided by defaultValidConfig()
				c.Agent.TrustBundlePath = ""
				c.Agent.TrustBundleSpiffeWorkloadAPI = testWorkloadAPIAddr
				c.Agent.InsecureBootstrap = true
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "trust_bundle_url and trust_bundle_spiffe_workload_api cannot both be set",
			expectError:        true,
			requireErrorPrefix: "only one of trust_bundle_url or trust_bundle_spiffe_workload_api can be specified, not both",
			input: func(c *Config) {
				// remove trust_bundle_path provided by defaultValidConfig()
				c.Agent.TrustBundlePath = ""
				c.Agent.TrustBundleURL = "https://foo.bar/trustbundle"
				c.Agent.TrustBundleSpiffeWorkloadAPI = testWorkloadAPIAddr
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "trust_bundle_path and trust_bundle_spiffe_workload_api cannot both be set",
			expectError:        true,
			requireErrorPrefix: "only one of trust_bundle_path or trust_bundle_spiffe_workload_api can be specified, not both",
			input: func(c *Config) {
				c.Agent.TrustBundlePath = "foo"
				c.Agent.TrustBundleSpiffeWorkloadAPI = testWorkloadAPIAddr
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "trust_bundle_unix_socket and trust_bundle_spiffe_workload_api cannot both be set",
			expectError:        true,
			requireErrorPrefix: "trust_bundle_unix_socket can not be used with trust_bundle_spiffe_workload_api",
			input: func(c *Config) {
				// remove trust_bundle_path provided by defaultValidConfig()
				c.Agent.TrustBundlePath = ""
				c.Agent.TrustBundleUnixSocket = "foo.bar"
				c.Agent.TrustBundleSpiffeWorkloadAPI = testWorkloadAPIAddr
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "trust_bundle_spiffe_workload_api must be a valid workload api endpoint address",
			expectError:        true,
			requireErrorPrefix: "trust_bundle_spiffe_workload_api is not a valid SPIFFE Workload API endpoint address",
			input: func(c *Config) {
				// remove trust_bundle_path provided by defaultValidConfig()
				c.Agent.TrustBundlePath = ""
				c.Agent.TrustBundleSpiffeWorkloadAPI = "/tmp/agent.sock"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "trust_bundle_spiffe_workload_api satisfies the trust bundle source requirement",
			input: func(c *Config) {
				// remove trust_bundle_path provided by defaultValidConfig()
				c.Agent.TrustBundlePath = ""
				c.Agent.TrustBundleSpiffeWorkloadAPI = testWorkloadAPIAddr
			},
			test: func(t *testing.T, c *agent.Config) {
				require.NotNil(t, c.TrustBundleSources)
			},
		},
		{
			msg:                "trust_bundle_url must start with https://",
			expectError:        true,
			requireErrorPrefix: "trust bundle URL must start with https://",
			input: func(c *Config) {
				// remove trust_bundle_path provided by defaultValidConfig()
				c.Agent.TrustBundlePath = ""
				c.Agent.TrustBundleURL = "foo.bar"
				c.Agent.InsecureBootstrap = false
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "trust_bundle_url must start with http:// when unix socket",
			expectError:        true,
			requireErrorPrefix: "trust bundle URL must start with http://",
			input: func(c *Config) {
				// remove trust_bundle_path provided by defaultValidConfig()
				c.Agent.TrustBundlePath = ""
				c.Agent.TrustBundleURL = "foo.bar"
				c.Agent.TrustBundleUnixSocket = "foo.bar"
				c.Agent.InsecureBootstrap = false
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "trust_bundle_url query params can not start with spiffe- when unix socket",
			expectError:        true,
			requireErrorPrefix: "trust_bundle_url query params can not start with spiffe-",
			input: func(c *Config) {
				// remove trust_bundle_path provided by defaultValidConfig()
				c.Agent.TrustBundlePath = ""
				c.Agent.TrustBundleURL = "http://localhost/trustbundle?spiffe-test=foo"
				c.Agent.TrustBundleUnixSocket = "foo.bar"
				c.Agent.InsecureBootstrap = false
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "trust_bundle_url query params can not start with spire- when unix socket",
			expectError:        true,
			requireErrorPrefix: "trust_bundle_url query params can not start with spire-",
			input: func(c *Config) {
				// remove trust_bundle_path provided by defaultValidConfig()
				c.Agent.TrustBundlePath = ""
				c.Agent.TrustBundleURL = "http://localhost/trustbundle?spire-test=foo"
				c.Agent.TrustBundleUnixSocket = "foo.bar"
				c.Agent.InsecureBootstrap = false
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "agent_svid_key_type is not set",
			input: func(c *Config) {
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, keymanager.ECP384, c.SVIDKeyType)
			},
		},
		{
			msg: "agent_svid_key_type is set",
			input: func(c *Config) {
				c.Agent.AgentSVIDKeyType = "rsa-4096"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, keymanager.RSA4096, c.SVIDKeyType)
			},
		},
		{
			msg:         "agent_svid_key_type invalid value",
			expectError: true,
			input: func(c *Config) {
				c.Agent.AgentSVIDKeyType = "not a key"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "workload_key_type is not set",
			input: func(c *Config) {
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, workloadkey.ECP384, c.WorkloadKeyType)
			},
		},
		{
			msg: "log_selectors is copied",
			input: func(c *Config) {
				c.Agent.LogSelectors = []string{"k8s:ns", "unix:user"}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, []string{"k8s:ns", "unix:user"}, c.LogSelectors)
			},
		},
		{
			msg: "workload_key_type is set",
			input: func(c *Config) {
				c.Agent.WorkloadX509SVIDKeyType = "rsa-2048"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, workloadkey.RSA2048, c.WorkloadKeyType)
			},
		},
		{
			msg: "workload_key_type is set to rsa-4096",
			input: func(c *Config) {
				c.Agent.WorkloadX509SVIDKeyType = "rsa-4096"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, workloadkey.RSA4096, c.WorkloadKeyType)
			},
		},
		{
			msg: "workload_key_type is set to ml-dsa-44",
			input: func(c *Config) {
				c.Agent.WorkloadX509SVIDKeyType = "ml-dsa-44"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, workloadkey.MLDSA44, c.WorkloadKeyType)
			},
		},
		{
			msg: "workload_key_type is set to ml-dsa-65",
			input: func(c *Config) {
				c.Agent.WorkloadX509SVIDKeyType = "ml-dsa-65"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, workloadkey.MLDSA65, c.WorkloadKeyType)
			},
		},
		{
			msg: "workload_key_type is set to ml-dsa-87",
			input: func(c *Config) {
				c.Agent.WorkloadX509SVIDKeyType = "ml-dsa-87"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, workloadkey.MLDSA87, c.WorkloadKeyType)
			},
		},
		{
			msg:         "workload_key_type invalid value",
			expectError: true,
			input: func(c *Config) {
				c.Agent.WorkloadX509SVIDKeyType = "not a key"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "health_checks check_interval is correctly parsed",
			input: func(c *Config) {
				c.HealthChecks.RawCheckInterval = "30s"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, 30*time.Second, c.HealthChecks.CheckInterval)
			},
		},
		{
			msg:         "invalid health_checks check_interval returns an error",
			expectError: true,
			input: func(c *Config) {
				c.HealthChecks.RawCheckInterval = "b"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:         "health_checks live_path without a leading slash returns an error",
			expectError: true,
			input: func(c *Config) {
				c.HealthChecks.ListenerEnabled = true
				c.HealthChecks.LivePath = "live"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:         "health_checks ready_path and live_path that are the same return an error",
			expectError: true,
			input: func(c *Config) {
				c.HealthChecks.ListenerEnabled = true
				c.HealthChecks.ReadyPath = "/health"
				c.HealthChecks.LivePath = "/health"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "health_checks paths are not checked when the listener is disabled",
			input: func(c *Config) {
				c.HealthChecks.LivePath = "live"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.NotNil(t, c)
			},
		},
		{
			msg:         "invalid log_level returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Agent.LogLevel = "not-a-valid-level"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:         "invalid log_format returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Agent.LogFormat = "not-a-valid-format"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			// not an OS specific case: unlike the signal based reopen, in
			// process rotation works on every platform
			msg: "log_file_rotation configures a self rotating log file",
			input: func(c *Config) {
				c.Agent.LogFile = filepath.Join(spiretest.TempDir(t), "agent.log")
				c.Agent.LogFileRotation = &log.RotationConfig{MaxSizeMB: new(10), MaxFiles: new(3)}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.NotNil(t, c.Log)
				require.NotNil(t, c.LogReopener)

				l := c.Log.(*log.Logger)
				// the temp dir cannot be removed on Windows while the log
				// file is still open
				t.Cleanup(func() { _ = l.Close() })

				rotatable, ok := l.Out.(*log.RotatableFile)
				require.True(t, ok, "expected a RotatableFile, got %T", l.Out)
				require.FileExists(t, rotatable.Name())
			},
		},
		{
			msg: "log_file without log_file_rotation stays reopenable",
			input: func(c *Config) {
				c.Agent.LogFile = filepath.Join(spiretest.TempDir(t), "agent.log")
			},
			test: func(t *testing.T, c *agent.Config) {
				require.NotNil(t, c.Log)
				require.NotNil(t, c.LogReopener)

				l := c.Log.(*log.Logger)
				// the temp dir cannot be removed on Windows while the log
				// file is still open
				t.Cleanup(func() { _ = l.Close() })

				require.IsType(t, &log.ReopenableFile{}, l.Out)
			},
		},
		{
			msg:                "log_file_rotation without log_file returns an error",
			expectError:        true,
			requireErrorPrefix: "log_file must be configured to use log_file_rotation",
			input: func(c *Config) {
				c.Agent.LogFileRotation = &log.RotationConfig{MaxSizeMB: new(10)}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "negative log_file_rotation max_size_mb returns an error",
			expectError:        true,
			requireErrorPrefix: "invalid log_file_rotation configuration: max_size_mb (-1) must not be negative",
			input: func(c *Config) {
				c.Agent.LogFile = "foo"
				c.Agent.LogFileRotation = &log.RotationConfig{MaxSizeMB: new(-1)}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "negative log_file_rotation max_files returns an error",
			expectError:        true,
			requireErrorPrefix: "invalid log_file_rotation configuration: max_files (-1) must not be negative",
			input: func(c *Config) {
				c.Agent.LogFile = "foo"
				c.Agent.LogFileRotation = &log.RotationConfig{MaxFiles: new(-1)}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "sync_interval parses a duration",
			input: func(c *Config) {
				c.Agent.Experimental.SyncInterval = "2s45ms"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.EqualValues(t, 2045000000, c.SyncInterval)
			},
		},
		{
			msg: "server_load_balancing_config defaults to empty",
			input: func(_ *Config) {
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Empty(t, c.ServerLoadBalancingConfig)
			},
		},
		{
			msg: "server_load_balancing_config is passed through",
			input: func(c *Config) {
				c.Agent.Experimental.ServerLoadBalancingConfig = `[ { "pick_first": {} } ]`
			},
			test: func(t *testing.T, c *agent.Config) {
				require.JSONEq(t, `[ { "pick_first": {} } ]`, c.ServerLoadBalancingConfig)
			},
		},
		{
			msg:         "invalid server_load_balancing_config returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Agent.Experimental.ServerLoadBalancingConfig = `pick_first`
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "sync_retry_backoff defaults to nil",
			input: func(_ *Config) {
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c.SyncRetryBackoff)
			},
		},
		{
			msg: "sync_retry_backoff is passed through",
			input: func(c *Config) {
				c.Agent.Experimental.SyncRetryBackoff = &syncRetryBackoffConfig{
					MaxInterval:       "30s",
					BackoffMultiplier: new(1.5),
					Jitter:            new(0.0),
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, &manager.SyncRetryBackoffConfig{
					MaxInterval: 30 * time.Second,
					Multiplier:  new(1.5),
					Jitter:      new(0.0),
				}, c.SyncRetryBackoff)
			},
		},
		{
			msg:                "invalid sync_retry_backoff max_interval returns an error",
			expectError:        true,
			requireErrorPrefix: "could not parse sync_retry_backoff.max_interval",
			input: func(c *Config) {
				c.Agent.Experimental.SyncRetryBackoff = &syncRetryBackoffConfig{MaxInterval: "moo"}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "zero sync_retry_backoff max_interval returns an error",
			expectError:        true,
			requireErrorPrefix: "sync_retry_backoff.max_interval (0s) must be greater than 0",
			input: func(c *Config) {
				c.Agent.Experimental.SyncRetryBackoff = &syncRetryBackoffConfig{MaxInterval: "0s"}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "negative sync_retry_backoff max_interval returns an error",
			expectError:        true,
			requireErrorPrefix: "sync_retry_backoff.max_interval (-1s) must be greater than 0",
			input: func(c *Config) {
				c.Agent.Experimental.SyncRetryBackoff = &syncRetryBackoffConfig{MaxInterval: "-1s"}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "sync_retry_backoff max_interval lower than the sync interval returns an error",
			expectError:        true,
			requireErrorPrefix: "effective sync_retry_backoff.max_interval (1s) must not be less than the sync interval (5s)",
			input: func(c *Config) {
				c.Agent.Experimental.SyncRetryBackoff = &syncRetryBackoffConfig{MaxInterval: "1s"}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "sync interval higher than the max interval it defaults to returns an error",
			expectError:        true,
			requireErrorPrefix: "effective sync_retry_backoff.max_interval (8m0s) must not be less than the sync interval (10m0s)",
			input: func(c *Config) {
				c.Agent.Experimental.SyncInterval = "10m"
				c.Agent.Experimental.SyncRetryBackoff = &syncRetryBackoffConfig{}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "sync_retry_backoff max_interval is compared against the configured sync interval",
			input: func(c *Config) {
				c.Agent.Experimental.SyncInterval = "500ms"
				c.Agent.Experimental.SyncRetryBackoff = &syncRetryBackoffConfig{MaxInterval: "1s"}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, &manager.SyncRetryBackoffConfig{MaxInterval: time.Second}, c.SyncRetryBackoff)
			},
		},
		{
			msg:                "sync_retry_backoff backoff_multiplier lower than one returns an error",
			expectError:        true,
			requireErrorPrefix: "sync_retry_backoff.backoff_multiplier (0.50) must not be less than 1",
			input: func(c *Config) {
				c.Agent.Experimental.SyncRetryBackoff = &syncRetryBackoffConfig{BackoffMultiplier: new(0.5)}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "sync_retry_backoff jitter out of range returns an error",
			expectError:        true,
			requireErrorPrefix: "sync_retry_backoff.jitter (1.00) must be in the [0, 1) range",
			input: func(c *Config) {
				c.Agent.Experimental.SyncRetryBackoff = &syncRetryBackoffConfig{Jitter: new(1.0)}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:         "invalid sync_interval returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Agent.Experimental.SyncInterval = "moo"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "sync_interval returns an error if negative",
			expectError:        true,
			requireErrorPrefix: "sync_interval (-5s) must be greater than 0",
			input: func(c *Config) {
				c.Agent.Experimental.SyncInterval = "-5s"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "sync_interval returns an error if zero",
			expectError:        true,
			requireErrorPrefix: "sync_interval (0s) must be greater than 0",
			input: func(c *Config) {
				c.Agent.Experimental.SyncInterval = "0s"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "rebootstrap_delay returns an error if negative",
			expectError:        true,
			requireErrorPrefix: "rebootstrap_delay (-1m0s) must not be negative",
			input: func(c *Config) {
				c.Agent.RebootstrapDelay = "-1m"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "rebootstrap_delay of zero is accepted",
			input: func(c *Config) {
				c.Agent.RebootstrapDelay = "0s"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, time.Duration(0), c.RebootstrapDelay)
			},
		},
		{
			msg: "x509_svid_cache_max_size is set",
			input: func(c *Config) {
				c.Agent.X509SVIDCacheMaxSize = 100
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, 100, c.X509SVIDCacheMaxSize)
			},
		},
		{
			msg: "x509_svid_cache_max_size is not set",
			input: func(c *Config) {
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, 0, c.X509SVIDCacheMaxSize)
			},
		},
		{
			msg: "x509_svid_cache_max_size is zero",
			input: func(c *Config) {
				c.Agent.X509SVIDCacheMaxSize = 0
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, 0, c.X509SVIDCacheMaxSize)
			},
		},
		{
			msg:         "x509_svid_cache_max_size is negative",
			expectError: true,
			input: func(c *Config) {
				c.Agent.X509SVIDCacheMaxSize = -10
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "allowed_foreign_jwt_claims provided",
			input: func(c *Config) {
				c.Agent.AllowedForeignJWTClaims = []string{"c1", "c2"}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, []string{"c1", "c2"}, c.AllowedForeignJWTClaims)
			},
		},
		{
			msg: "SDS configurables are provided",
			input: func(c *Config) {
				c.Agent.SDS.DefaultSVIDName = "DefaultSVIDName"
				c.Agent.SDS.DefaultBundleName = "DefaultBundleName"
				c.Agent.SDS.DefaultAllBundlesName = "DefaultAllBundlesName"
				c.Agent.SDS.DisableSPIFFECertValidation = true
			},
			test: func(t *testing.T, c *agent.Config) {
				assert.Equal(t, "DefaultSVIDName", c.DefaultSVIDName)
				assert.Equal(t, "DefaultBundleName", c.DefaultBundleName)
				assert.Equal(t, "DefaultAllBundlesName", c.DefaultAllBundlesName)
				assert.True(t, c.DisableSPIFFECertValidation)
			},
		},
		{
			msg:   "public endpoint is enabled by default",
			input: func(c *Config) {},
			test: func(t *testing.T, c *agent.Config) {
				require.NotNil(t, c.BindAddress)
				require.False(t, c.DisableWorkloadAPI)
				require.False(t, c.DisableSDSAPI)
			},
		},
		{
			msg: "disable_workload_api keeps public endpoint enabled",
			input: func(c *Config) {
				c.Agent.DisableWorkloadAPI = true
			},
			test: func(t *testing.T, c *agent.Config) {
				require.NotNil(t, c.BindAddress)
				require.True(t, c.DisableWorkloadAPI)
				require.False(t, c.DisableSDSAPI)
			},
		},
		{
			msg: "disable_sds_api keeps public endpoint enabled",
			input: func(c *Config) {
				c.Agent.DisableSDSAPI = true
			},
			test: func(t *testing.T, c *agent.Config) {
				require.NotNil(t, c.BindAddress)
				require.False(t, c.DisableWorkloadAPI)
				require.True(t, c.DisableSDSAPI)
			},
		},
		{
			msg: "disable_workload_api and disable_sds_api disable public endpoint",
			input: func(c *Config) {
				c.Agent.DisableWorkloadAPI = true
				c.Agent.DisableSDSAPI = true
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c.BindAddress)
				require.True(t, c.DisableWorkloadAPI)
				require.True(t, c.DisableSDSAPI)
			},
		},
		{
			msg: "allowed_foreign_jwt_claims no provided",
			input: func(c *Config) {
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Empty(t, c.AllowedForeignJWTClaims)
			},
		},
		{
			msg: "warn_on_long_trust_domain",
			input: func(c *Config) {
				c.Agent.TrustDomain = strings.Repeat("a", 256)
			},
			logOptions: func(t *testing.T) []log.Option {
				return []log.Option{
					func(logger *log.Logger) error {
						logger.SetOutput(io.Discard)
						hook := test.NewLocal(logger.Logger)
						t.Cleanup(func() {
							spiretest.AssertLogsContainEntries(t, hook.AllEntries(), []spiretest.LogEntry{
								{
									Data:  map[string]any{"trust_domain": strings.Repeat("a", 256)},
									Level: logrus.WarnLevel,
									Message: "Configured trust domain name should be less than 255 characters to be " +
										"SPIFFE compliant; a longer trust domain name may impact interoperability",
								},
							})
						})
						return nil
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				assert.NotNil(t, c)
			},
		},
		{
			msg: "broker allowed reference types parse object entries",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "type.googleapis.com/spiffe.broker.KubernetesObjectReference", AllowOverTCP: true},
								{TypeURL: "type.googleapis.com/spiffe.broker.WorkloadPIDReference"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Len(t, c.Broker.Brokers, 1)
				require.Equal(t, []agentbroker.AllowedReferenceType{
					{TypeURL: "type.googleapis.com/spiffe.broker.KubernetesObjectReference", AllowOverTCP: true},
					{TypeURL: "type.googleapis.com/spiffe.broker.WorkloadPIDReference"},
				}, c.Broker.Brokers[0].AllowedReferenceTypes)
			},
		},
		{
			msg: "broker reattest interval parses a duration",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress:      "127.0.0.1:8443",
					ReattestInterval: "2m",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "type.googleapis.com/spiffe.broker.WorkloadPIDReference"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, 2*time.Minute, c.Broker.ReattestInterval)
			},
		},
		{
			msg:                "broker reattest interval must parse",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.reattest_interval:",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress:      "127.0.0.1:8443",
					ReattestInterval: "nope",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "type.googleapis.com/spiffe.broker.WorkloadPIDReference"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "broker reattest interval must be at least one minute",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.reattest_interval must be at least 1m",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress:      "127.0.0.1:8443",
					ReattestInterval: "30s",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "type.googleapis.com/spiffe.broker.WorkloadPIDReference"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "broker reattest jitter parses a fraction",
			input: func(c *Config) {
				jitter := 0.2
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress:    "127.0.0.1:8443",
					ReattestJitter: &jitter,
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "type.googleapis.com/spiffe.broker.WorkloadPIDReference"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.NotNil(t, c.Broker.ReattestJitter)
				//nolint:testifylint // float-compare flags exact float equality. Config conversion copies the value unchanged.
				require.Equal(t, 0.2, *c.Broker.ReattestJitter)
			},
		},
		{
			msg:                "broker reattest jitter must be in range",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.reattest_jitter (1.00) must be in the [0, 1) range",
			input: func(c *Config) {
				jitter := 1.0
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress:    "127.0.0.1:8443",
					ReattestJitter: &jitter,
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "type.googleapis.com/spiffe.broker.WorkloadPIDReference"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "broker reattest jitter must not be negative",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.reattest_jitter (-0.10) must be in the [0, 1) range",
			input: func(c *Config) {
				jitter := -0.1
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress:    "127.0.0.1:8443",
					ReattestJitter: &jitter,
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "type.googleapis.com/spiffe.broker.WorkloadPIDReference"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "broker allowed_reference_types is required",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.brokers[spiffe://example.org/broker].allowed_reference_types: must list at least one reference type URL",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{ID: "spiffe://example.org/broker"},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "broker allowed reference type requires type_url",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.brokers[spiffe://example.org/broker].allowed_reference_types[0].type_url: must be specified",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "broker wildcard may not be combined with an attestable reference type",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.brokers[spiffe://example.org/broker].allowed_reference_types: wildcard \"*\" may only be combined with reference types that require an explicit grant",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "*"},
								{TypeURL: "type.googleapis.com/spiffe.broker.KubernetesObjectReference"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			// The wildcard does not grant the selector reference, so the two
			// must be able to coexist.
			msg: "broker wildcard may be combined with the selector reference",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "*"},
								{TypeURL: agentbroker.SelectorReferenceTypeURL},
							},
							SelectorAssertion: &brokerSelectorAssertionHCLConfig{
								AllowedSelectorTypes: []string{"k8s_psat"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, []agentbroker.AllowedReferenceType{
					{TypeURL: "*"},
					{TypeURL: agentbroker.SelectorReferenceTypeURL},
				}, c.Broker.Brokers[0].AllowedReferenceTypes)
				require.Equal(t, &agentbroker.SelectorAssertion{
					AllowedSelectorTypes: []string{"k8s_psat"},
				}, c.Broker.Brokers[0].SelectorAssertion)
			},
		},
		{
			// The runtime matches SelectorReference on the protobuf message name,
			// not the verbatim type URL, so config validation must too. A
			// non-canonical prefix is still an explicit-grant type.
			msg: "broker wildcard may be combined with a non-canonical selector reference",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "*"},
								{TypeURL: "example.com/spire.api.types.SelectorReference"},
							},
							SelectorAssertion: &brokerSelectorAssertionHCLConfig{
								AllowedSelectorTypes: []string{"k8s_psat"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, []agentbroker.AllowedReferenceType{
					{TypeURL: "*"},
					{TypeURL: "example.com/spire.api.types.SelectorReference"},
				}, c.Broker.Brokers[0].AllowedReferenceTypes)
				require.Equal(t, &agentbroker.SelectorAssertion{
					AllowedSelectorTypes: []string{"k8s_psat"},
				}, c.Broker.Brokers[0].SelectorAssertion)
			},
		},
		{
			// Without this the agent would start cleanly and then deny every
			// request from the broker at runtime.
			msg:                "broker non-canonical selector reference requires a selector_assertion block",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.brokers[spiffe://example.org/broker]: reference type \"example.com/spire.api.types.SelectorReference\" requires a selector_assertion block",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "example.com/spire.api.types.SelectorReference"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "broker non-canonical selector reference satisfies selector_assertion",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "example.com/spire.api.types.SelectorReference"},
							},
							SelectorAssertion: &brokerSelectorAssertionHCLConfig{
								AllowedSelectorTypes: []string{"k8s_psat"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, &agentbroker.SelectorAssertion{
					AllowedSelectorTypes: []string{"k8s_psat"},
				}, c.Broker.Brokers[0].SelectorAssertion)
			},
		},
		{
			// Entries are keyed by type URL, so a repeat would otherwise let the
			// last one silently win, here flipping allow_over_tcp on.
			msg:                "broker rejects a duplicate reference type",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.brokers[spiffe://example.org/broker].allowed_reference_types[1].type_url: duplicate reference type \"type.googleapis.com/spiffe.broker.KubernetesObjectReference\"",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "type.googleapis.com/spiffe.broker.KubernetesObjectReference"},
								{TypeURL: "type.googleapis.com/spiffe.broker.KubernetesObjectReference", AllowOverTCP: true},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "broker rejects a duplicate wildcard reference type",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.brokers[spiffe://example.org/broker].allowed_reference_types[1].type_url: duplicate reference type \"*\"",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "*"},
								{TypeURL: "*", AllowOverTCP: true},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "broker rejects a duplicate selector reference type",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.brokers[spiffe://example.org/broker].allowed_reference_types[1].type_url: duplicate reference type \"type.googleapis.com/spire.api.types.SelectorReference\"",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: agentbroker.SelectorReferenceTypeURL},
								{TypeURL: agentbroker.SelectorReferenceTypeURL, AllowOverTCP: true},
							},
							SelectorAssertion: &brokerSelectorAssertionHCLConfig{
								AllowedSelectorTypes: []string{"k8s_psat"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "broker selector_assertion round-trips",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: agentbroker.SelectorReferenceTypeURL},
							},
							SelectorAssertion: &brokerSelectorAssertionHCLConfig{
								// Duplicates are deduped silently.
								AllowedSelectorTypes: []string{"k8s_psat", "github_actions", "k8s_psat"},
								MaxSelectors:         32,
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, &agentbroker.SelectorAssertion{
					AllowedSelectorTypes: []string{"k8s_psat", "github_actions"},
					MaxSelectors:         32,
				}, c.Broker.Brokers[0].SelectorAssertion)
			},
		},
		{
			msg:                "broker selector reference requires a selector_assertion block",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.brokers[spiffe://example.org/broker]: reference type \"type.googleapis.com/spire.api.types.SelectorReference\" requires a selector_assertion block",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: agentbroker.SelectorReferenceTypeURL},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "broker selector_assertion requires the selector reference type",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.brokers[spiffe://example.org/broker].selector_assertion: requires reference type \"type.googleapis.com/spire.api.types.SelectorReference\" in allowed_reference_types",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: "type.googleapis.com/spiffe.broker.WorkloadPIDReference"},
							},
							SelectorAssertion: &brokerSelectorAssertionHCLConfig{
								AllowedSelectorTypes: []string{"k8s_psat"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			// TCP for asserted selectors is opted into with allow_over_tcp on the
			// reference type entry, exactly as for any other reference type.
			msg: "broker selector reference accepts allow_over_tcp on the reference type",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: agentbroker.SelectorReferenceTypeURL, AllowOverTCP: true},
							},
							SelectorAssertion: &brokerSelectorAssertionHCLConfig{
								AllowedSelectorTypes: []string{"k8s_psat"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, []agentbroker.AllowedReferenceType{
					{TypeURL: agentbroker.SelectorReferenceTypeURL, AllowOverTCP: true},
				}, c.Broker.Brokers[0].AllowedReferenceTypes)
			},
		},
		{
			msg:                "broker selector_assertion requires at least one selector type",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.brokers[spiffe://example.org/broker].selector_assertion.allowed_selector_types: must list at least one selector type",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: agentbroker.SelectorReferenceTypeURL},
							},
							SelectorAssertion: &brokerSelectorAssertionHCLConfig{},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "broker selector_assertion rejects a wildcard selector type",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.brokers[spiffe://example.org/broker].selector_assertion.allowed_selector_types[0]: wildcard \"*\" is not supported; list selector types explicitly",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: agentbroker.SelectorReferenceTypeURL},
							},
							SelectorAssertion: &brokerSelectorAssertionHCLConfig{
								AllowedSelectorTypes: []string{"*"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "broker selector_assertion rejects a selector type containing a colon",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.brokers[spiffe://example.org/broker].selector_assertion.allowed_selector_types[0]: selector type must not contain ':'",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: agentbroker.SelectorReferenceTypeURL},
							},
							SelectorAssertion: &brokerSelectorAssertionHCLConfig{
								AllowedSelectorTypes: []string{"k8s_psat:ns"},
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                "broker selector_assertion rejects a negative max_selectors",
			expectError:        true,
			requireErrorPrefix: "experimental.broker.brokers[spiffe://example.org/broker].selector_assertion.max_selectors: must not be negative; omit it to use the default",
			input: func(c *Config) {
				c.Agent.Experimental.Broker = &brokerHCLConfig{
					BindAddress: "127.0.0.1:8443",
					Brokers: []brokerHCLEntry{
						{
							ID: "spiffe://example.org/broker",
							AllowedReferenceTypes: []brokerAllowedReferenceTypeHCLEntry{
								{TypeURL: agentbroker.SelectorReferenceTypeURL},
							},
							SelectorAssertion: &brokerSelectorAssertionHCLConfig{
								AllowedSelectorTypes: []string{"k8s_psat"},
								MaxSelectors:         -1,
							},
						},
					},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "availability_target parses a duration",
			input: func(c *Config) {
				c.Agent.AvailabilityTarget = "24h"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Equal(t, 24*time.Hour, c.AvailabilityTarget)
			},
		},
		{
			msg:         "availability_target is too short",
			expectError: true,
			input: func(c *Config) {
				c.Agent.AvailabilityTarget = "1h"
			},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c)
			},
		},

		{
			msg:   "require PQ KEM is disabled (default)",
			input: func(c *Config) {},
			test: func(t *testing.T, c *agent.Config) {
				require.False(t, c.TLSPolicy.RequirePQKEM)
			},
		},
		{
			msg: "require PQ KEM is enabled",
			input: func(c *Config) {
				c.Agent.Experimental.RequirePQKEM = true
			},
			test: func(t *testing.T, c *agent.Config) {
				require.True(t, c.TLSPolicy.RequirePQKEM)
			},
		},
		{
			msg:   "TLS config is omitted by default",
			input: func(c *Config) {},
			test: func(t *testing.T, c *agent.Config) {
				require.Nil(t, c.TLSPolicy.TLSCfg)
			},
		},
		{
			msg: "TLS config is configured",
			input: func(c *Config) {
				c.Agent.TLSConfig = &tlspolicy.TLSConfig{
					MinTLSVersion:    "VersionTLS13",
					CipherSuites:     []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
					CurvePreferences: []string{"X25519", "secp256r1"},
				}
			},
			test: func(t *testing.T, c *agent.Config) {
				require.NotNil(t, c.TLSPolicy.TLSCfg)
				require.Equal(t, uint16(tls.VersionTLS13), c.TLSPolicy.TLSCfg.MinTLSVersion)
				require.Nil(t, c.TLSPolicy.TLSCfg.CipherSuites)
				require.Equal(t, []tls.CurveID{tls.X25519, tls.CurveP256}, c.TLSPolicy.TLSCfg.CurvePreferences)
			},
		},
		{
			msg: "jwt_svid_cache_hit_timeout sets the client timeout and logs warning",
			input: func(c *Config) {
				c.Agent.Experimental.JWTSVIDCacheHitTimeout = "10s"
			},
			logOptions: func(t *testing.T) []log.Option {
				return []log.Option{
					func(logger *log.Logger) error {
						logger.SetOutput(io.Discard)
						hook := test.NewLocal(logger.Logger)
						t.Cleanup(func() {
							spiretest.AssertLogsContainEntries(t, hook.AllEntries(), []spiretest.LogEntry{
								{
									Level:   logrus.WarnLevel,
									Message: "The use of 'jwt_svid_cache_hit_timeout' is experimental",
								},
							})
						})
						return nil
					},
				}
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.NotNil(t, ac)
				assert.Equal(t, 10*time.Second, client.RPCTimeoutWithCacheHit)
			},
		},
		{
			msg:                "jwt_svid_cache_hit_timeout returns an error if < 5s",
			expectError:        true,
			requireErrorPrefix: "jwt_svid_cache_hit_timeout (4s) must be greater than 5s",
			input: func(c *Config) {
				c.Agent.Experimental.JWTSVIDCacheHitTimeout = "4s"
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg:                "jwt_svid_cache_hit_timeout returns an error if >= 30s",
			expectError:        true,
			requireErrorPrefix: "jwt_svid_cache_hit_timeout (30s) must be less than 30s",
			input: func(c *Config) {
				c.Agent.Experimental.JWTSVIDCacheHitTimeout = "30s"
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg: "rpc_timeout is accepted and logs warning",
			input: func(c *Config) {
				c.Agent.Experimental.RPCTimeout = "10s"
			},
			logOptions: func(t *testing.T) []log.Option {
				return []log.Option{
					func(logger *log.Logger) error {
						logger.SetOutput(io.Discard)
						hook := test.NewLocal(logger.Logger)
						t.Cleanup(func() {
							spiretest.AssertLogsContainEntries(t, hook.AllEntries(), []spiretest.LogEntry{
								{
									Level:   logrus.WarnLevel,
									Message: "The use of 'rpc_timeout' is experimental",
								},
							})
						})
						return nil
					},
				}
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.NotNil(t, ac)
			},
		},
		{
			msg:                "rpc_timeout returns an error if <= 0",
			expectError:        true,
			requireErrorPrefix: "rpc_timeout (0s) must be greater than 0",
			input: func(c *Config) {
				c.Agent.Experimental.RPCTimeout = "0s"
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg:                "rpc_timeout returns an error if invalid duration",
			expectError:        true,
			requireErrorPrefix: "could not parse rpc_timeout:",
			input: func(c *Config) {
				c.Agent.Experimental.RPCTimeout = "invalid"
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg: "max_bundle_workers is accepted and logs warning",
			input: func(c *Config) {
				c.Agent.Experimental.MaxBundleWorkers = 5
			},
			logOptions: func(t *testing.T) []log.Option {
				return []log.Option{
					func(logger *log.Logger) error {
						logger.SetOutput(io.Discard)
						hook := test.NewLocal(logger.Logger)
						t.Cleanup(func() {
							spiretest.AssertLogsContainEntries(t, hook.AllEntries(), []spiretest.LogEntry{
								{
									Level:   logrus.WarnLevel,
									Message: "The use of 'max_bundle_workers' is experimental",
								},
							})
						})
						return nil
					},
				}
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.NotNil(t, ac)
			},
		},
		{
			msg:                "max_bundle_workers returns an error if < 1",
			expectError:        true,
			requireErrorPrefix: "max_bundle_workers (-1) must be greater than 0",
			input: func(c *Config) {
				c.Agent.Experimental.MaxBundleWorkers = -1
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg: "ratelimit defaults to zero (disabled)",
			input: func(c *Config) {
				// no ratelimit config set
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Equal(t, agent.WorkloadAPIRateLimitConfig{}, ac.WorkloadAPIRateLimit)
			},
		},
		{
			msg: "ratelimit fetch_x509_svid is configurable",
			input: func(c *Config) {
				v := 100
				c.Agent.Experimental.RateLimit.FetchX509SVID = &v
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Equal(t, 100, ac.WorkloadAPIRateLimit.FetchX509SVID)
				require.Equal(t, 0, ac.WorkloadAPIRateLimit.FetchJWTSVID)
			},
		},
		{
			msg: "ratelimit both methods are configurable",
			input: func(c *Config) {
				a, d := 1, 3
				c.Agent.Experimental.RateLimit.FetchX509SVID = &a
				c.Agent.Experimental.RateLimit.FetchJWTSVID = &d
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Equal(t, agent.WorkloadAPIRateLimitConfig{
					FetchX509SVID: 1,
					FetchJWTSVID:  3,
				}, ac.WorkloadAPIRateLimit)
			},
		},
		{
			msg:         "ratelimit fetch_x509_svid negative value returns an error",
			expectError: true,
			input: func(c *Config) {
				v := -1
				c.Agent.Experimental.RateLimit.FetchX509SVID = &v
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg:         "ratelimit fetch_jwt_svid negative value returns an error",
			expectError: true,
			input: func(c *Config) {
				v := -1
				c.Agent.Experimental.RateLimit.FetchJWTSVID = &v
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg: "ratelimit all eight knobs are configurable",
			input: func(c *Config) {
				a, b, d, e, f, g, h, i := 10, 20, 30, 40, 50, 60, 70, 80
				c.Agent.Experimental.RateLimit.FetchX509SVID = &a
				c.Agent.Experimental.RateLimit.FetchJWTSVID = &b
				c.Agent.Experimental.RateLimit.FetchX509Bundles = &d
				c.Agent.Experimental.RateLimit.FetchJWTBundles = &e
				c.Agent.Experimental.RateLimit.FetchWITSVID = &f
				c.Agent.Experimental.RateLimit.FetchWITBundles = &g
				c.Agent.Experimental.RateLimit.StreamSecrets = &h
				c.Agent.Experimental.RateLimit.FetchSecrets = &i
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Equal(t, agent.WorkloadAPIRateLimitConfig{
					FetchX509SVID:    10,
					FetchJWTSVID:     20,
					FetchX509Bundles: 30,
					FetchJWTBundles:  40,
					FetchWITSVID:     50,
					FetchWITBundles:  60,
					StreamSecrets:    70,
					FetchSecrets:     80,
				}, ac.WorkloadAPIRateLimit)
			},
		},
		{
			msg:         "ratelimit fetch_x509_bundles negative value returns an error",
			expectError: true,
			input: func(c *Config) {
				v := -1
				c.Agent.Experimental.RateLimit.FetchX509Bundles = &v
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg:         "ratelimit fetch_jwt_bundles negative value returns an error",
			expectError: true,
			input: func(c *Config) {
				v := -1
				c.Agent.Experimental.RateLimit.FetchJWTBundles = &v
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg:         "ratelimit fetch_wit_svid negative value returns an error",
			expectError: true,
			input: func(c *Config) {
				v := -1
				c.Agent.Experimental.RateLimit.FetchWITSVID = &v
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg:         "ratelimit fetch_wit_bundles negative value returns an error",
			expectError: true,
			input: func(c *Config) {
				v := -1
				c.Agent.Experimental.RateLimit.FetchWITBundles = &v
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg:         "ratelimit stream_secrets negative value returns an error",
			expectError: true,
			input: func(c *Config) {
				v := -1
				c.Agent.Experimental.RateLimit.StreamSecrets = &v
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg:         "ratelimit fetch_secrets negative value returns an error",
			expectError: true,
			input: func(c *Config) {
				v := -1
				c.Agent.Experimental.RateLimit.FetchSecrets = &v
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg: "wit_svid_cache_max_size is configurable",
			input: func(c *Config) {
				c.Agent.Experimental.WITSVIDCacheMaxSize = 100
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Equal(t, 100, ac.WITSVIDCacheMaxSize)
			},
		},
		{
			msg:                "wit_svid_cache_max_size negative value returns an error",
			expectError:        true,
			requireErrorPrefix: "experimental.wit_svid_cache_max_size should not be negative",
			input: func(c *Config) {
				c.Agent.Experimental.WITSVIDCacheMaxSize = -1
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.Nil(t, ac)
			},
		},
		{
			msg:   "WIT-SVIDs are disabled by default",
			input: func(c *Config) {},
			test: func(t *testing.T, ac *agent.Config) {
				require.False(t, ac.EnableWITSVIDs)
			},
		},
		{
			msg: "enable_wit_svids enables WIT-SVIDs",
			input: func(c *Config) {
				c.Agent.Experimental.EnableWITSVIDs = true
			},
			test: func(t *testing.T, ac *agent.Config) {
				require.True(t, ac.EnableWITSVIDs)
			},
		},
	}
	cases = append(cases, newAgentConfigCasesOS(t)...)
	for _, testCase := range cases {
		input := defaultValidConfig()

		testCase.input(input)

		t.Run(testCase.msg, func(t *testing.T) {
			for k, v := range testCase.env {
				t.Setenv(k, v)
			}

			var logOpts []log.Option
			if testCase.logOptions != nil {
				logOpts = testCase.logOptions(t)
			}

			ac, err := NewAgentConfig(input, logOpts, false)
			if testCase.expectError {
				require.Error(t, err)
				if testCase.requireErrorPrefix != "" {
					spiretest.RequireErrorPrefix(t, err, testCase.requireErrorPrefix)
				}
			} else {
				require.NoError(t, err)
			}

			testCase.test(t, ac)
		})
	}
}

func TestParseTLSConfigFromHCL(t *testing.T) {
	const configString = `
agent {
    data_dir = "."
    log_level = "INFO"
    server_address = "127.0.0.1"
    server_port = "8081"
    trust_domain = "example.org"
    insecure_bootstrap = true
    tls_config {
        min_tls_version = "VersionTLS13"
        cipher_suites = [
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        ]
        curve_preferences = [
            "X25519MLKEM768",
            "X25519",
            "secp256r1",
        ]
    }
    experimental {
        require_pq_kem = true
    }
}
plugins {}
`
	c := &Config{}
	require.NoError(t, hcl.Decode(c, configString))

	require.NotNil(t, c.Agent.TLSConfig)
	require.Equal(t, "VersionTLS13", c.Agent.TLSConfig.MinTLSVersion)
	require.Equal(t, []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, c.Agent.TLSConfig.CipherSuites)
	require.Equal(t, []string{"X25519MLKEM768", "X25519", "secp256r1"}, c.Agent.TLSConfig.CurvePreferences)
	require.True(t, c.Agent.Experimental.RequirePQKEM)

	valid := defaultValidConfig()
	valid.Agent.InsecureBootstrap = true
	valid.Agent.TrustBundlePath = ""
	valid.Agent.TLSConfig = c.Agent.TLSConfig
	valid.Agent.Experimental.RequirePQKEM = c.Agent.Experimental.RequirePQKEM

	ac, err := NewAgentConfig(valid, nil, false)
	require.NoError(t, err)
	require.True(t, ac.TLSPolicy.RequirePQKEM)
	require.NotNil(t, ac.TLSPolicy.TLSCfg)
	require.Equal(t, uint16(tls.VersionTLS13), ac.TLSPolicy.TLSCfg.MinTLSVersion)
	require.Nil(t, ac.TLSPolicy.TLSCfg.CipherSuites)
	require.Equal(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}, ac.TLSPolicy.TLSCfg.CurvePreferences)
}

func TestParseBrokerAllowedReferenceTypes(t *testing.T) {
	file, err := os.CreateTemp("", "spire-agent-broker-*.conf")
	require.NoError(t, err)
	defer os.Remove(file.Name())

	_, err = file.WriteString(`
agent {
    experimental {
        broker {
            bind_address      = "127.0.0.1:8443"
            reattest_interval = "2m"
            reattest_jitter   = 0.2
            brokers = [
                {
                    id = "spiffe://example.org/broker"
                    allowed_reference_types = [
                        {
                            type_url = "type.googleapis.com/spiffe.broker.KubernetesObjectReference"
                            allow_over_tcp = true
                        },
                        {
                            type_url = "type.googleapis.com/spiffe.broker.WorkloadPIDReference"
                        },
                    ]
                },
            ]
        }
    }
}
`)
	require.NoError(t, err)
	require.NoError(t, file.Close())

	c, err := ParseFile(file.Name(), false)
	require.NoError(t, err)
	require.NotNil(t, c.Agent.Experimental.Broker)
	require.Equal(t, "2m", c.Agent.Experimental.Broker.ReattestInterval)
	require.NotNil(t, c.Agent.Experimental.Broker.ReattestJitter)
	//nolint:testifylint // float-compare flags exact float equality. HCL and the Go literal round 0.2 to the same float64.
	require.Equal(t, 0.2, *c.Agent.Experimental.Broker.ReattestJitter)
	require.Equal(t, []brokerAllowedReferenceTypeHCLEntry{
		{TypeURL: "type.googleapis.com/spiffe.broker.KubernetesObjectReference", AllowOverTCP: true},
		{TypeURL: "type.googleapis.com/spiffe.broker.WorkloadPIDReference"},
	}, c.Agent.Experimental.Broker.Brokers[0].AllowedReferenceTypes)
}

// defaultValidConfig returns the bare minimum config required to
// pass validation etc
func defaultValidConfig() *Config {
	c := defaultConfig()

	c.Agent.DataDir = "."
	c.Agent.ServerAddress = "192.168.1.1"
	c.Agent.ServerPort = 1337
	c.Agent.TrustBundlePath = path.Join(util.ProjectRoot(), "conf/agent/dummy_root_ca.crt")
	c.Agent.TrustDomain = "example.org"

	c.Plugins = &ast.ObjectList{}

	return c
}

func TestWarnOnUnknownConfig(t *testing.T) {
	testFileDir := "../../../../test/fixture/config"

	type logEntry struct {
		section string
		keys    string
	}

	cases := []struct {
		msg                string
		confFile           string
		expectedLogEntries []logEntry
	}{
		{
			msg:      "in root block",
			confFile: "server_and_agent_bad_root_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "top-level",
					keys:    "unknown_option1,unknown_option2",
				},
			},
		},
		{
			msg:      "in agent block",
			confFile: "agent_bad_agent_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "agent",
					keys:    "unknown_option1,unknown_option2",
				},
			},
		},
		// TODO: Re-enable unused key detection for telemetry. See
		// https://github.com/spiffe/spire/issues/1101 for more information
		//
		// {
		// 	msg:            "in telemetry block",
		// 	confFile:   "server_and_agent_bad_telemetry_block.conf",
		// 	expectedLogEntries: []logEntry{
		// 		{
		// 			section: "telemetry",
		// 			keys:    "unknown_option1,unknown_option2",
		// 		},
		// 	},
		// },
		{
			msg:      "in nested Prometheus block",
			confFile: "server_and_agent_bad_nested_Prometheus_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "Prometheus",
					keys:    "unknown_option1,unknown_option2",
				},
			},
		},
		{
			msg:      "in nested DogStatsd block",
			confFile: "server_and_agent_bad_nested_DogStatsd_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "DogStatsd",
					keys:    "unknown_option1,unknown_option2",
				},
				{
					section: "DogStatsd",
					keys:    "unknown_option3,unknown_option4",
				},
			},
		},
		{
			msg:      "in nested Statsd block",
			confFile: "server_and_agent_bad_nested_Statsd_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "Statsd",
					keys:    "unknown_option1,unknown_option2",
				},
				{
					section: "Statsd",
					keys:    "unknown_option3,unknown_option4",
				},
			},
		},
		{
			msg:      "in nested M3 block",
			confFile: "server_and_agent_bad_nested_M3_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "M3",
					keys:    "unknown_option1,unknown_option2",
				},
				{
					section: "M3",
					keys:    "unknown_option3,unknown_option4",
				},
			},
		},
		{
			msg:      "in nested InMem block",
			confFile: "server_and_agent_bad_nested_InMem_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "InMem",
					keys:    "unknown_option1,unknown_option2",
				},
			},
		},
		{
			msg:      "in nested health_checks block",
			confFile: "server_and_agent_bad_nested_health_checks_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "health check",
					keys:    "unknown_option1,unknown_option2",
				},
			},
		},
		{
			msg:      "in nested ratelimit block",
			confFile: "agent_bad_nested_ratelimit_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "ratelimit",
					keys:    "unknown_option1,unknown_option2",
				},
			},
		},
		{
			msg:      "in nested log_file_rotation block",
			confFile: "agent_bad_nested_log_file_rotation_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "log_file_rotation",
					keys:    "unknown_option1,unknown_option2",
				},
			},
		},
	}

	for _, testCase := range cases {
		c, err := ParseFile(filepath.Join(testFileDir, testCase.confFile), false)
		require.NoError(t, err)

		t.Run(testCase.msg, func(t *testing.T) {
			log, hook := test.NewNullLogger()
			err := checkForUnknownConfig(c, log)
			require.EqualError(t, err, "unknown configuration detected")

			var logEntries []spiretest.LogEntry
			for _, expectedLogEntry := range testCase.expectedLogEntries {
				logEntries = append(logEntries, spiretest.LogEntry{
					Level:   logrus.ErrorLevel,
					Message: "Unknown configuration detected",
					Data: logrus.Fields{
						"section": expectedLogEntry.section,
						"keys":    expectedLogEntry.keys,
					},
				})
			}
			spiretest.AssertLogsContainEntries(t, hook.AllEntries(), logEntries)
		})
	}
}

func TestJoinTokenFile(t *testing.T) {
	// Test successful join token file reading
	t.Run("join_token_file should be correctly configured", func(t *testing.T) {
		tmpFile, err := os.CreateTemp("", "join_token_test")
		require.NoError(t, err)
		defer os.Remove(tmpFile.Name())

		_, err = tmpFile.WriteString("test-token-from-file")
		require.NoError(t, err)
		tmpFile.Close()

		input := defaultValidConfig()
		input.Agent.JoinTokenFile = tmpFile.Name()

		ac, err := NewAgentConfig(input, nil, false)
		require.NoError(t, err)
		require.Equal(t, "test-token-from-file", ac.JoinToken)
	})

	// Test whitespace trimming
	t.Run("join_token_file should trim whitespace", func(t *testing.T) {
		tmpFile, err := os.CreateTemp("", "join_token_test")
		require.NoError(t, err)
		defer os.Remove(tmpFile.Name())

		_, err = tmpFile.WriteString("  \n\t test-token-with-whitespace \t\n  ")
		require.NoError(t, err)
		tmpFile.Close()

		input := defaultValidConfig()
		input.Agent.JoinTokenFile = tmpFile.Name()

		ac, err := NewAgentConfig(input, nil, false)
		require.NoError(t, err)
		require.Equal(t, "test-token-with-whitespace", ac.JoinToken)
	})

	// Test empty file error
	t.Run("join_token_file with empty file should error", func(t *testing.T) {
		tmpFile, err := os.CreateTemp("", "join_token_test")
		require.NoError(t, err)
		defer os.Remove(tmpFile.Name())
		tmpFile.Close()

		input := defaultValidConfig()
		input.Agent.JoinTokenFile = tmpFile.Name()

		_, err = NewAgentConfig(input, nil, false)
		require.Error(t, err)
		spiretest.RequireErrorPrefix(t, err, "join token file is empty")
	})

	// Test whitespace-only file error
	t.Run("join_token_file with only whitespace should error", func(t *testing.T) {
		tmpFile, err := os.CreateTemp("", "join_token_test")
		require.NoError(t, err)
		defer os.Remove(tmpFile.Name())

		_, err = tmpFile.WriteString("  \n\t  \n  ")
		require.NoError(t, err)
		tmpFile.Close()

		input := defaultValidConfig()
		input.Agent.JoinTokenFile = tmpFile.Name()

		_, err = NewAgentConfig(input, nil, false)
		require.Error(t, err)
		spiretest.RequireErrorPrefix(t, err, "join token file is empty")
	})

	// Test non-existent file error
	t.Run("join_token_file with non-existent file should error", func(t *testing.T) {
		input := defaultValidConfig()
		input.Agent.JoinTokenFile = "/non/existent/file"

		_, err := NewAgentConfig(input, nil, false)
		require.Error(t, err)
		spiretest.RequireErrorPrefix(t, err, "unable to read join token file")
	})

	// Test mutual exclusivity with join_token
	t.Run("join_token and join_token_file cannot both be set", func(t *testing.T) {
		input := defaultValidConfig()
		input.Agent.JoinToken = "token-value"
		input.Agent.JoinTokenFile = "/path/to/token"

		_, err := NewAgentConfig(input, nil, false)
		require.Error(t, err)
		spiretest.RequireErrorPrefix(t, err, "only one of join_token or join_token_file can be specified, not both")
	})
}

// TestLogOptions verifies the log options given to NewAgentConfig are applied, and are overridden
// by values from the config file
func TestLogOptions(t *testing.T) {
	fd, err := os.CreateTemp("", "test")
	require.NoError(t, err)
	require.NoError(t, fd.Close())
	defer os.Remove(fd.Name())

	logFile, err := log.NewReopenableFile(fd.Name())
	require.NoError(t, err)
	logOptions := []log.Option{
		log.WithLevel("DEBUG"),
		log.WithFormat(log.JSONFormat),
		log.WithReopenableOutputFile(logFile),
	}

	agentConfig, err := NewAgentConfig(defaultValidConfig(), logOptions, false)
	require.NoError(t, err)

	logger := agentConfig.Log.(*log.Logger).Logger

	// defaultConfig() sets level to info,  which should override DEBUG set above
	require.Equal(t, logrus.InfoLevel, logger.Level)

	// JSON Formatter and output file should be set from above
	require.IsType(t, &logrus.JSONFormatter{}, logger.Formatter)
	require.Equal(t, fd.Name(), logger.Out.(*log.ReopenableFile).Name())
}

func TestExpandEnv(t *testing.T) {
	require.NoError(t, os.Setenv("TEST_DATA_TRUST_DOMAIN", "example.org"))

	cases := []struct {
		expandEnv     bool
		expectedValue string
	}{
		{
			expandEnv:     true,
			expectedValue: "example.org",
		},
		{
			expandEnv:     false,
			expectedValue: "$TEST_DATA_TRUST_DOMAIN",
		},
	}

	for _, testCase := range cases {
		c, err := ParseFile("../../../../test/fixture/config/agent_good_templated.conf", testCase.expandEnv)
		require.NoError(t, err)
		assert.Equal(t, testCase.expectedValue, c.Agent.TrustDomain)
	}
}
