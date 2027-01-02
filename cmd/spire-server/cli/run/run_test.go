package run

import (
	"context"
	"crypto/tls"
	"crypto/x509/pkix"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/common/log"
	"github.com/spiffe/spire/pkg/common/plugindecode"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/tlspolicy"
	"github.com/spiffe/spire/pkg/server"
	bundleClient "github.com/spiffe/spire/pkg/server/bundle/client"
	"github.com/spiffe/spire/pkg/server/credtemplate"
	"github.com/spiffe/spire/pkg/server/datastore/sqlcommon"
	"github.com/spiffe/spire/pkg/server/endpoints/bundle"
	"github.com/spiffe/spire/pkg/server/plugin/keymanager"
	upstreamdisk "github.com/spiffe/spire/pkg/server/plugin/upstreamauthority/disk"
	"github.com/spiffe/spire/test/configtest"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mergeInputCase struct {
	msg       string
	fileInput func(*Config)
	cliFlags  []string
	test      func(*testing.T, *Config)
}

type newServerConfigCase struct {
	msg                 string
	expectError         bool
	expectErrorContains string
	input               func(*Config)
	logOptions          func(t *testing.T) []log.Option
	test                func(*testing.T, *server.Config)
}

func TestParseConfigGood(t *testing.T) {
	c, err := ParseFile(configFile, false)
	require.NoError(t, err)

	// Check for server configurations
	assert.Equal(t, "127.0.0.1", c.Server.BindAddress)
	assert.Equal(t, 8081, c.Server.BindPort)
	assert.Equal(t, "example.org", c.Server.TrustDomain)
	assert.Equal(t, "INFO", c.Server.LogLevel)
	assert.Equal(t, "0.0.0.0", c.Server.Federation.BundleEndpoint.Address)
	assert.Equal(t, 8443, c.Server.Federation.BundleEndpoint.Port)
	assert.Equal(t, "example.org", c.Server.Federation.BundleEndpoint.ACME.DomainName)
	assert.Len(t, c.Server.Federation.FederatesWith, 4)
	assert.Equal(t, "https://9.10.11.12:8443", c.Server.Federation.FederatesWith["domain3.test"].BundleEndpointURL)
	trustDomainConfig, err := parseBundleEndpointProfile(c.Server.Federation.FederatesWith["domain3.test"])
	require.NoError(t, err)
	assert.Equal(t, trustDomainConfig.EndpointProfile.(bundleClient.HTTPSSPIFFEProfile).EndpointSPIFFEID, spiffeid.RequireFromString("spiffe://different-domain.test/my-spiffe-bundle-endpoint-server"))
	assert.Equal(t, "https://13.14.15.16:8444", c.Server.Federation.FederatesWith["domain4.test"].BundleEndpointURL)
	trustDomainConfig, err = parseBundleEndpointProfile(c.Server.Federation.FederatesWith["domain4.test"])
	require.NoError(t, err)
	_, ok := trustDomainConfig.EndpointProfile.(bundleClient.HTTPSWebProfile)
	assert.True(t, ok)
	assert.True(t, c.Server.AuditLogEnabled)
	assert.True(t, c.Server.AuditLogExcludeAgentSync)
	assert.Equal(t, []string{"10.0.0.0/8", "172.16.0.0/12"}, c.Server.ProxyProtocolTrustedCIDRs)
	assert.True(t, c.Server.Experimental.RequirePQKEM)
	testParseConfigGoodOS(t, c)

	// Parse/reprint cycle trims outer whitespace
	const data = `join_token = "PLUGIN-SERVER-NOT-A-SECRET"`

	// Check for plugins configurations
	expectedPluginConfigs := catalog.PluginConfigs{
		{
			Type:       "plugin_type_server",
			Name:       "plugin_name_server",
			Path:       "./pluginServerCmd",
			Checksum:   "pluginServerChecksum",
			DataSource: catalog.FixedData{Data: data, Format: catalog.ConfigFormatHCL},
			Disabled:   false,
		},
		{
			Type:       "plugin_type_server",
			Name:       "plugin_disabled",
			Path:       "./pluginServerCmd",
			Checksum:   "pluginServerChecksum",
			DataSource: catalog.FixedData{Data: data, Format: catalog.ConfigFormatHCL},
			Disabled:   true,
		},
		{
			Type:       "plugin_type_server",
			Name:       "plugin_enabled",
			Path:       "./pluginServerCmd",
			Checksum:   "pluginServerChecksum",
			DataSource: catalog.FileData{Path: "plugin.conf", Format: catalog.ConfigFormatHCL},
			Disabled:   false,
		},
	}

	pluginConfigs, err := catalog.PluginConfigsFromHCLNode(c.Plugins)
	require.NoError(t, err)
	require.Equal(t, expectedPluginConfigs, pluginConfigs)
}

func TestParseFile_YAML(t *testing.T) {
	for _, name := range []string{"server_good_posix", "server_yaml_parity"} {
		t.Run(name, func(t *testing.T) {
			hclConf, err := ParseFile("../../../../test/fixture/config/"+name+".conf", false)
			require.NoError(t, err)
			yamlConf, err := ParseFile("../../../../test/fixture/config/"+name+".yaml", false)
			require.NoError(t, err)
			require.NotNil(t, yamlConf.PluginsRaw)
			require.Empty(t, yamlConf.YAMLUnknownKeys)

			setYAMLProfilesFromHCL(t, hclConf)
			hclConf.ConfigFormat = catalog.ConfigFormatYAML
			hclConf.Server.Experimental.EnableYAMLConfig = true
			configtest.RequireYAMLParity(t, hclConf, yamlConf, hclConf.Plugins, yamlConf.PluginsRaw, decodeServerPluginData)
		})
	}
}

// setYAMLProfilesFromHCL decodes the HCL bundle endpoint profiles into the
// fields that YAML configurations use, so both can be compared.
func setYAMLProfilesFromHCL(t *testing.T, c *Config) {
	federation := c.Server.Federation
	if federation == nil {
		return
	}
	if be := federation.BundleEndpoint; be != nil && be.Profile != nil {
		text, err := parseBundleEndpointProfileASTNode(be.Profile)
		require.NoError(t, err)
		be.ProfileConfig = new(bundleEndpointConfigProfile)
		require.NoError(t, hcl.Decode(be.ProfileConfig, text))
	}
	for td, fw := range federation.FederatesWith {
		if fw.BundleEndpointProfile == nil {
			continue
		}
		text, err := parseBundleEndpointProfileASTNode(fw.BundleEndpointProfile)
		require.NoError(t, err)
		fw.BundleEndpointProfileConfig = new(bundleEndpointProfileConfig)
		require.NoError(t, hcl.Decode(fw.BundleEndpointProfileConfig, text))
		federation.FederatesWith[td] = fw
	}
}

func decodeServerPluginData(t *testing.T, pluginType, pluginName, data string, format catalog.ConfigFormat) any {
	switch pluginType + "/" + pluginName {
	case "DataStore/sql":
		config, err := sqlcommon.BuildConfig(data, format)
		require.NoError(t, err)
		config.DatabaseTypeNode, config.DatabaseTypeYAML = nil, nil
		return config
	case "UpstreamAuthority/disk":
		config := new(upstreamdisk.Configuration)
		require.NoError(t, plugindecode.DecodeConfig(data, format, config))
		return config
	}
	return nil
}

func TestNewServerConfig_YAMLProfiles(t *testing.T) {
	certPath, err := filepath.Abs("../../../../conf/server/dummy_upstream_ca.crt")
	require.NoError(t, err)
	keyPath, err := filepath.Abs("../../../../conf/server/dummy_upstream_ca.key")
	require.NoError(t, err)

	parse := func(t *testing.T, federation string) *Config {
		path := filepath.Join(t.TempDir(), "server.yaml")
		config := `server:
  bind_address: 127.0.0.1
  bind_port: 8081
  trust_domain: example.org
  log_level: INFO
  data_dir: ` + t.TempDir() + `
  experimental:
    enable_yaml_config: true
  federation:
` + federation + `
plugins:
  KeyManager:
    memory:
      plugin_data: {}
`
		require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
		c, err := ParseFile(path, false)
		require.NoError(t, err)
		require.Empty(t, c.YAMLUnknownKeys)
		return c
	}

	t.Run("valid", func(t *testing.T) {
		c := parse(t, `    bundle_endpoint:
      address: 0.0.0.0
      port: 8443
      profile:
        https_web:
          serving_cert_file:
            cert_file_path: `+certPath+`
            key_file_path: `+keyPath+`
            file_sync_interval: 1h
    federates_with:
      domain1.test:
        bundle_endpoint_url: https://1.2.3.4:8443
        bundle_endpoint_profile:
          https_spiffe:
            endpoint_spiffe_id: spiffe://domain1.test/beserver
      domain2.test:
        bundle_endpoint_url: https://example.org:8443
        bundle_endpoint_profile:
          https_web: {}`)
		sc, err := NewServerConfig(c, nil, false)
		require.NoError(t, err)
		require.NotNil(t, sc.Federation.BundleEndpoint.DiskCertManager)
		require.Equal(t, bundleClient.HTTPSSPIFFEProfile{EndpointSPIFFEID: spiffeid.RequireFromString("spiffe://domain1.test/beserver")},
			sc.Federation.FederatesWith[spiffeid.RequireTrustDomainFromString("domain1.test")].EndpointProfile)
		require.Equal(t, bundleClient.HTTPSWebProfile{},
			sc.Federation.FederatesWith[spiffeid.RequireTrustDomainFromString("domain2.test")].EndpointProfile)
	})

	for _, tt := range []struct {
		name, federation, err string
	}{
		{
			name: "two bundle endpoint profiles",
			federation: `    bundle_endpoint:
      profile:
        https_spiffe: {}
        https_web: {}`,
			err: "exactly one bundle endpoint profile is expected",
		},
		{
			name: "two federates_with profiles",
			federation: `    federates_with:
      domain1.test:
        bundle_endpoint_url: https://1.2.3.4:8443
        bundle_endpoint_profile:
          https_spiffe:
            endpoint_spiffe_id: spiffe://domain1.test/beserver
          https_web: {}`,
			err: "exactly one bundle endpoint profile is expected",
		},
		{
			// A profile key without a value is not considered set.
			name: "profile without value",
			federation: `    federates_with:
      domain1.test:
        bundle_endpoint_url: https://1.2.3.4:8443
        bundle_endpoint_profile:
          https_web:`,
			err: "no bundle endpoint profile defined",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewServerConfig(parse(t, tt.federation), nil, false)
			require.ErrorContains(t, err, tt.err)
		})
	}
}

func TestParseFile_YAMLUnknownKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("server:\n  trust_domain: example.org\n  trustDomain: example.org\n"), 0o600))
	c, err := ParseFile(path, false)
	require.NoError(t, err)
	require.Equal(t, "example.org", c.Server.TrustDomain)
	require.Equal(t, []string{"trustDomain (line 3)"}, c.YAMLUnknownKeys)

	log, hook := test.NewNullLogger()
	require.EqualError(t, checkForUnknownConfig(c, log), "unknown configuration detected")
	require.Equal(t, "trustDomain (line 3)", hook.LastEntry().Data["keys"])
}

func TestParseFile_YAMLErrors(t *testing.T) {
	for _, tt := range []struct {
		name, config, err string
	}{
		{"wrong type", "server:\n  bind_port: notanumber\n", "cannot unmarshal"},
		{"multiple documents", "server: {}\n---\nserver: {}\n", "multiple YAML documents are not supported"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tt.config), 0o600))
			_, err := ParseFile(path, false)
			require.ErrorContains(t, err, tt.err)
		})
	}
}

func TestParseFile_YAMLExpandEnv(t *testing.T) {
	t.Setenv("TEST_YAML_TRUST_DOMAIN", "example.org")
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("server:\n  trust_domain: $TEST_YAML_TRUST_DOMAIN\n"), 0o600))
	c, err := ParseFile(path, true)
	require.NoError(t, err)
	require.Equal(t, "example.org", c.Server.TrustDomain)
}

func TestValidateConfig_YAMLRequiresExperimentalFlag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	config := "server:\n  bind_address: 127.0.0.1\n  bind_port: 8081\n  trust_domain: example.org\n  data_dir: /tmp\nplugins:\n  KeyManager:\n    memory: {}\n"
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	c, err := ParseFile(path, false)
	require.NoError(t, err)
	require.EqualError(t, validateConfig(c), "YAML configuration is experimental: set experimental.enable_yaml_config to true to use it")

	c.Server.Experimental.EnableYAMLConfig = true
	require.NoError(t, validateConfig(c))
}

func TestValidateConfig_YAMLWithoutPlugins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("server:\n  bind_address: 127.0.0.1\n  bind_port: 8081\n  trust_domain: example.org\n  data_dir: /tmp\n  experimental:\n    enable_yaml_config: true\n"), 0o600))
	c, err := ParseFile(path, false)
	require.NoError(t, err)
	require.EqualError(t, validateConfig(c), "plugins section must be configured")
}

func TestMergeInput(t *testing.T) {
	cases := []mergeInputCase{
		{
			msg:       "bind_address should default to 0.0.0.0 if not set",
			fileInput: func(c *Config) {},
			cliFlags:  []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "0.0.0.0", c.Server.BindAddress)
			},
		},
		{
			msg: "bind_address should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.BindAddress = "10.0.0.1"
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "10.0.0.1", c.Server.BindAddress)
			},
		},
		{
			msg: "bind_address should be configurable by CLI flag",
			fileInput: func(c *Config) {
				c.Server.BindAddress = ""
			},
			cliFlags: []string{"-bindAddress=10.0.0.1"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "10.0.0.1", c.Server.BindAddress)
			},
		},
		{
			msg: "bind_address specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Server.BindAddress = "10.0.0.1"
			},
			cliFlags: []string{"-bindAddress=10.0.0.2"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "10.0.0.2", c.Server.BindAddress)
			},
		},
		{
			msg:       "bind_port should default to 8081 if not set",
			fileInput: func(c *Config) {},
			cliFlags:  []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, 8081, c.Server.BindPort)
			},
		},
		{
			msg: "bind_port should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.BindPort = 1337
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, 1337, c.Server.BindPort)
			},
		},
		{
			msg:       "bind_port should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliFlags:  []string{"-serverPort=1337"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, 1337, c.Server.BindPort)
			},
		},
		{
			msg: "bind_port specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Server.BindPort = 1336
			},
			cliFlags: []string{"-serverPort=1337"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, 1337, c.Server.BindPort)
			},
		},
		{
			msg: "ca_key_type should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.CAKeyType = "rsa-2048"
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "rsa-2048", c.Server.CAKeyType)
			},
		},
		{
			msg: "ca_subject should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.CASubject = &caSubjectConfig{
					Country:      []string{"test-country"},
					Organization: []string{"test-org"},
					CommonName:   "test-cn",
				}
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, []string{"test-country"}, c.Server.CASubject.Country)
				require.Equal(t, []string{"test-org"}, c.Server.CASubject.Organization)
				require.Equal(t, "test-cn", c.Server.CASubject.CommonName)
			},
		},
		{
			msg: "ca_ttl should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.CATTL = "1h"
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "1h", c.Server.CATTL)
			},
		},
		{
			msg: "data_dir should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.DataDir = "foo"
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Server.DataDir)
			},
		},
		{
			msg:       "data_dir should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliFlags:  []string{"-dataDir=foo"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Server.DataDir)
			},
		},
		{
			msg: "data_dir specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Server.DataDir = "foo"
			},
			cliFlags: []string{"-dataDir=bar"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "bar", c.Server.DataDir)
			},
		},
		{
			msg: "disable_jwt_svids should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.DisableJWTSVIDs = true
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Server.DisableJWTSVIDs)
			},
		},
		{
			msg: "jwt_issuer should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.JWTIssuer = "ISSUER"
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "ISSUER", c.Server.JWTIssuer)
			},
		},
		{
			msg: "wit_issuer should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.Experimental.WITIssuer = "WIT_ISSUER"
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "WIT_ISSUER", c.Server.Experimental.WITIssuer)
			},
		},
		{
			msg: "default_wit_svid_ttl should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.Experimental.DefaultWITSVIDTTL = "4h"
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "4h", c.Server.Experimental.DefaultWITSVIDTTL)
			},
		},
		{
			msg: "log_file should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.LogFile = "foo"
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Server.LogFile)
			},
		},
		{
			msg:       "log_file should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliFlags:  []string{"-logFile=foo"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Server.LogFile)
			},
		},
		{
			msg: "log_file specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Server.LogFile = "foo"
			},
			cliFlags: []string{"-logFile=bar"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "bar", c.Server.LogFile)
			},
		},
		{
			msg:       "log_format should default to log.DefaultFormat if not set",
			fileInput: func(c *Config) {},
			cliFlags:  []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, log.DefaultFormat, c.Server.LogFormat)
			},
		},
		{
			msg: "log_format should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.LogFormat = "JSON"
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "JSON", c.Server.LogFormat)
			},
		},
		{
			msg:       "log_format should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliFlags:  []string{"-logFormat=JSON"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "JSON", c.Server.LogFormat)
			},
		},
		{
			msg: "log_format specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Server.LogFormat = "TEXT"
			},
			cliFlags: []string{"-logFormat=JSON"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "JSON", c.Server.LogFormat)
			},
		},
		{
			msg:       "log_level should default to INFO if not set",
			fileInput: func(c *Config) {},
			cliFlags:  []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "INFO", c.Server.LogLevel)
			},
		},
		{
			msg: "log_level should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.LogLevel = "DEBUG"
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "DEBUG", c.Server.LogLevel)
			},
		},
		{
			msg:       "log_level should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliFlags:  []string{"-logLevel=DEBUG"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "DEBUG", c.Server.LogLevel)
			},
		},
		{
			msg: "log_level specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Server.LogLevel = "WARN"
			},
			cliFlags: []string{"-logLevel=DEBUG"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "DEBUG", c.Server.LogLevel)
			},
		},
		{
			msg:       "log_source_location should default to false if not set",
			fileInput: func(c *Config) {},
			cliFlags:  []string{},
			test: func(t *testing.T, c *Config) {
				require.False(t, c.Server.LogSourceLocation)
			},
		},
		{
			msg: "log_source_location should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.LogSourceLocation = true
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Server.LogSourceLocation)
			},
		},
		{
			msg:       "log_source_location should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliFlags:  []string{"-logSourceLocation"},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Server.LogSourceLocation)
			},
		},
		{
			msg: "log_source_location specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Server.LogSourceLocation = false
			},
			cliFlags: []string{"-logSourceLocation"},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Server.LogSourceLocation)
			},
		},
		{
			msg: "default_x509_svid_ttl should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.DefaultX509SVIDTTL = "2h"
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "2h", c.Server.DefaultX509SVIDTTL)
			},
		},
		{
			msg: "default_jwt_svid_ttl should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.DefaultJWTSVIDTTL = "3h"
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "3h", c.Server.DefaultJWTSVIDTTL)
			},
		},
		{
			msg:       "trust_domain should not have a default value",
			fileInput: func(c *Config) {},
			cliFlags:  []string{},
			test: func(t *testing.T, c *Config) {
				require.Empty(t, c.Server.TrustDomain)
			},
		},
		{
			msg: "trust_domain should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.TrustDomain = "foo"
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Server.TrustDomain)
			},
		},
		{
			// TODO: should it really?
			msg:       "trust_domain should be configurable by CLI flag",
			fileInput: func(c *Config) {},
			cliFlags:  []string{"-trustDomain=foo"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "foo", c.Server.TrustDomain)
			},
		},
		{
			msg: "trust_domain specified by CLI flag should take precedence over file",
			fileInput: func(c *Config) {
				c.Server.TrustDomain = "foo"
			},
			cliFlags: []string{"-trustDomain=bar"},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, "bar", c.Server.TrustDomain)
			},
		},
		{
			msg: "audit_log_enabled should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.AuditLogEnabled = true
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Server.AuditLogEnabled)
			},
		},
		{
			msg: "proxy_protocol_trusted_cidrs should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.ProxyProtocolTrustedCIDRs = []string{"10.0.0.0/8"}
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.Equal(t, []string{"10.0.0.0/8"}, c.Server.ProxyProtocolTrustedCIDRs)
			},
		},
		{
			msg: "require_pq_kem should be configurable by file",
			fileInput: func(c *Config) {
				c.Server.Experimental.RequirePQKEM = true
			},
			cliFlags: []string{},
			test: func(t *testing.T, c *Config) {
				require.True(t, c.Server.Experimental.RequirePQKEM)
			},
		},
	}
	cases = append(cases, mergeInputCasesOS(t)...)

	for _, testCase := range cases {
		fileInput := &Config{Server: &serverConfig{}}

		testCase.fileInput(fileInput)
		cliInput, err := parseFlags("run", testCase.cliFlags, os.Stderr)
		require.NoError(t, err)

		t.Run(testCase.msg, func(t *testing.T) {
			i, err := mergeInput(fileInput, cliInput)
			require.NoError(t, err)

			testCase.test(t, i)
		})
	}
}

func TestNewServerConfig(t *testing.T) {
	assertLogsContainEntries := func(expectedEntries []spiretest.LogEntry) func(t *testing.T) []log.Option {
		return func(t *testing.T) []log.Option {
			return []log.Option{
				func(logger *log.Logger) error {
					logger.SetOutput(io.Discard)
					hook := test.NewLocal(logger.Logger)
					t.Cleanup(func() {
						spiretest.AssertLogsContainEntries(t, hook.AllEntries(), expectedEntries)
					})
					return nil
				},
			}
		}
	}

	cases := []newServerConfigCase{
		{
			msg: "incompatible TTL includes lifetime alert fields",
			input: func(c *Config) {
				c.Server.CATTL = "1h"
				c.Server.DefaultX509SVIDTTL = "20m"
			},
			logOptions: assertLogsContainEntries([]spiretest.LogEntry{
				{
					Level:   logrus.WarnLevel,
					Message: "default_x509_svid_ttl is too high for the configured ca_ttl value. SVIDs with shorter lifetimes may be issued. Please set default_x509_svid_ttl to 10m or less, or the ca_ttl to 2h or more, to guarantee the full default_x509_svid_ttl lifetime when CA rotations are scheduled.",
					Data: logrus.Fields{
						telemetry.Alert:        "true",
						telemetry.AlertType:    telemetry.ShortenedLifetimeAlertType,
						telemetry.TTLName:      "default_x509_svid_ttl",
						telemetry.RequestedTTL: "1200",
						telemetry.MaxTTL:       "600",
						telemetry.CATTL:        "3600",
					},
				},
			}),
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, time.Hour, c.CATTL)
			},
		},
		{
			msg: "prune_attested_nodes_expired_for should be correctly parsed",
			input: func(c *Config) {
				c.Server.PruneAttestedNodesExpiredFor = "720h"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, 720*time.Hour, c.PruneAttestedNodesExpiredFor)
			},
		},
		{
			msg:         "negative prune_attested_nodes_expired_for should return an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.PruneAttestedNodesExpiredFor = "-1h"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "prune_attested_nodes_batch_size should be correctly parsed",
			input: func(c *Config) {
				c.Server.PruneAttestedNodesExpiredFor = "1h"
				c.Server.PruneAttestedNodesBatchSize = 5000
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, 5000, c.PruneAttestedNodesBatchSize)
			},
		},
		{
			msg: "prune_attested_nodes_batch_size is left unset for the datastore to default",
			input: func(c *Config) {
				c.Server.PruneAttestedNodesExpiredFor = "1h"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, 0, c.PruneAttestedNodesBatchSize)
			},
		},
		{
			msg: "bind_address and bind_port should be correctly parsed",
			input: func(c *Config) {
				c.Server.BindAddress = "192.168.1.1"
				c.Server.BindPort = 1337
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "192.168.1.1", c.BindAddress.IP.String())
				require.Equal(t, 1337, c.BindAddress.Port)
			},
		},
		{
			msg: "IPv6 bind_address in square brackets and bind_port should be correctly parsed",
			input: func(c *Config) {
				c.Server.BindAddress = "[2001:101::]"
				c.Server.BindPort = 1337
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "2001:101::", c.BindAddress.IP.String())
				require.Equal(t, 1337, c.BindAddress.Port)
			},
		},
		{
			msg: "IPv6 bind_address without square brackets and bind_port should be correctly parsed",
			input: func(c *Config) {
				c.Server.BindAddress = "2001:101::"
				c.Server.BindPort = 1337
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "2001:101::", c.BindAddress.IP.String())
				require.Equal(t, 1337, c.BindAddress.Port)
			},
		},
		{
			msg: "bind_address with hostname value should be correctly parsed",
			input: func(c *Config) {
				c.Server.BindAddress = "localhost"
				c.Server.BindPort = 1337
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "127.0.0.1", c.BindAddress.IP.String())
			},
		},
		{
			msg:         "invalid bind_address should return an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.BindAddress = "^[notavalidhostname*!"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:         "invalid bind_port should return an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.BindAddress = "localhost"
				c.Server.BindPort = -1337
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "data_dir should be correctly configured",
			input: func(c *Config) {
				c.Server.DataDir = "foo"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "foo", c.DataDir)
			},
		},
		{
			msg: "trust_domain should be correctly parsed",
			input: func(c *Config) {
				c.Server.TrustDomain = "foo"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "spiffe://foo", c.TrustDomain.IDString())
			},
		},
		{
			msg:         "invalid trust_domain should return an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.TrustDomain = "i'm invalid"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "disable_jwt_svids is correctly configured",
			input: func(c *Config) {
				c.Server.DisableJWTSVIDs = true
			},
			test: func(t *testing.T, c *server.Config) {
				require.True(t, c.DisableJWTSVIDs)
			},
		},
		{
			msg: "jwt_issuer is correctly configured",
			input: func(c *Config) {
				c.Server.JWTIssuer = "ISSUER"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "ISSUER", c.JWTIssuer)
			},
		},
		{
			msg: "wit_issuer is correctly configured",
			input: func(c *Config) {
				c.Server.Experimental.WITIssuer = "WIT_ISSUER"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "WIT_ISSUER", c.WITIssuer)
			},
		},
		{
			msg: "allow_nonconforming_agent_ids defaults to false",
			input: func(c *Config) {
			},
			test: func(t *testing.T, c *server.Config) {
				require.False(t, c.Experimental.AllowNonconformingAgentIDs)
			},
		},
		{
			msg: "allow_nonconforming_agent_ids is correctly configured",
			input: func(c *Config) {
				c.Server.Experimental.AllowNonconformingAgentIDs = true
			},
			test: func(t *testing.T, c *server.Config) {
				require.True(t, c.Experimental.AllowNonconformingAgentIDs)
			},
		},
		{
			msg: "logger gets set correctly",
			input: func(c *Config) {
				c.Server.LogLevel = "WARN"
				c.Server.LogFormat = "TEXT"
			},
			test: func(t *testing.T, c *server.Config) {
				require.NotNil(t, c.Log)

				l := c.Log.(*log.Logger)
				require.Equal(t, logrus.WarnLevel, l.Level)
				require.IsType(t, &logrus.TextFormatter{}, l.Formatter)
			},
		},
		{
			msg: "log_level and log_format are case insensitive",
			input: func(c *Config) {
				c.Server.LogLevel = "wArN"
				c.Server.LogFormat = "TeXt"
			},
			test: func(t *testing.T, c *server.Config) {
				require.NotNil(t, c.Log)

				l := c.Log.(*log.Logger)
				require.Equal(t, logrus.WarnLevel, l.Level)
				require.IsType(t, &logrus.TextFormatter{}, l.Formatter)
			},
		},
		{
			msg:         "invalid log_level returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.LogLevel = "not-a-valid-level"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:         "invalid log_format returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.LogFormat = "not-a-valid-format"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			// not an OS specific case: unlike the signal based reopen, in
			// process rotation works on every platform
			msg: "log_file_rotation configures a self rotating log file",
			input: func(c *Config) {
				c.Server.LogFile = filepath.Join(spiretest.TempDir(t), "server.log")
				c.Server.LogFileRotation = &log.RotationConfig{MaxSizeMB: new(10), MaxFiles: new(3)}
			},
			test: func(t *testing.T, c *server.Config) {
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
				c.Server.LogFile = filepath.Join(spiretest.TempDir(t), "server.log")
			},
			test: func(t *testing.T, c *server.Config) {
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
			msg: "bundle endpoint is parsed and configured correctly",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: &bundleEndpointConfig{
						Address:     "192.168.1.1",
						Port:        1337,
						RefreshHint: "10m",
					},
				}
			},
			logOptions: assertLogsContainEntries([]spiretest.LogEntry{
				{
					Level:   logrus.WarnLevel,
					Message: "Bundle endpoint is configured but has no profile set, using https_spiffe as default; please configure a profile explicitly. This will be fatal in a future release.",
					Data: logrus.Fields{
						telemetry.Alert:     "true",
						telemetry.AlertType: telemetry.DeprecatedConfigAlertType,
					},
				},
			}),
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "192.168.1.1", c.Federation.BundleEndpoint.Address.IP.String())
				require.Equal(t, 1337, c.Federation.BundleEndpoint.Address.Port)
				require.Equal(t, 10*time.Minute, c.Federation.BundleEndpoint.RefreshHint)
			},
		},
		{
			msg: "bundle endpoint without an address listens on all interfaces",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: bundleEndpointProfileHTTPSSPIFFETest(t),
				}
				c.Server.Federation.BundleEndpoint.Address = ""
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c.Federation.BundleEndpoint.Address.IP)
				require.Equal(t, ":8443", c.Federation.BundleEndpoint.Address.String())
			},
		},
		{
			msg: "bundle endpoint accepts a bracketed IPv6 address",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: bundleEndpointProfileHTTPSSPIFFETest(t),
				}
				c.Server.Federation.BundleEndpoint.Address = "[::1]"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "::1", c.Federation.BundleEndpoint.Address.IP.String())
			},
		},
		{
			msg: "bundle endpoint resolves localhost to a loopback address",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: bundleEndpointProfileHTTPSSPIFFETest(t),
				}
				c.Server.Federation.BundleEndpoint.Address = "localhost"
			},
			test: func(t *testing.T, c *server.Config) {
				require.True(t, c.Federation.BundleEndpoint.Address.IP.IsLoopback())
				require.Equal(t, 8443, c.Federation.BundleEndpoint.Address.Port)
			},
		},
		{
			msg:                 "bundle endpoint rejects an unresolvable address",
			expectErrorContains: `could not resolve federation.bundle_endpoint.address "127.0.0.256":`,
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: bundleEndpointProfileHTTPSSPIFFETest(t),
				}
				c.Server.Federation.BundleEndpoint.Address = "127.0.0.256"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:                 "bundle endpoint rejects an empty bracketed address",
			expectErrorContains: `could not resolve federation.bundle_endpoint.address "[]": no IP address`,
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: bundleEndpointProfileHTTPSSPIFFETest(t),
				}
				c.Server.Federation.BundleEndpoint.Address = "[]"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "bundle endpoint has acme",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: &bundleEndpointConfig{
						ACME: &bundleEndpointACMEConfig{
							DirectoryURL: "somepath.tt",
							DomainName:   "example.org",
							Email:        "mail@example.org",
							ToSAccepted:  true,
						},
					},
				}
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
									Message: "ACME configuration within the bundle_endpoint is deprecated. Please use ACME configuration as part of the https_web profile instead.",
									Data: logrus.Fields{
										telemetry.Alert:     "true",
										telemetry.AlertType: telemetry.DeprecatedConfigAlertType,
									},
								},
							})
						})
						return nil
					},
				}
			},
			test: func(t *testing.T, c *server.Config) {
				expectACME := &bundle.ACMEConfig{
					DirectoryURL: "somepath.tt",
					DomainName:   "example.org",
					Email:        "mail@example.org",
					ToSAccepted:  true,
					CacheDir:     "bundle-acme",
				}
				require.Equal(t, expectACME, c.Federation.BundleEndpoint.ACME)
			},
		},
		{
			msg: "bundle endpoint has spiffe profile",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: bundleEndpointProfileHTTPSSPIFFETest(t),
				}
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "0.0.0.0", c.Federation.BundleEndpoint.Address.IP.String())
				require.Equal(t, 8443, c.Federation.BundleEndpoint.Address.Port)
				require.Equal(t, 10*time.Minute, c.Federation.BundleEndpoint.RefreshHint)
				require.Nil(t, c.Federation.BundleEndpoint.ACME)
			},
		},
		{
			msg: "bundle endpoint has web profile",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: bundleEndpointProfileHTTPSWebACMETest(t),
				}
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "0.0.0.0", c.Federation.BundleEndpoint.Address.IP.String())
				require.Equal(t, 8443, c.Federation.BundleEndpoint.Address.Port)
				require.Equal(t, 10*time.Minute, c.Federation.BundleEndpoint.RefreshHint)

				expectACME := &bundle.ACMEConfig{
					DomainName: "example.org",
					Email:      "mail@example.org",
					CacheDir:   "bundle-acme",
				}
				require.Equal(t, expectACME, c.Federation.BundleEndpoint.ACME)
				require.Nil(t, c.Federation.BundleEndpoint.DiskCertManager)
			},
		},
		{
			msg: "bundle endpoint has web profile with certs on disk",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: bundleEndpointProfileHTTPSWebServingCertFileTest(t),
				}
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "0.0.0.0", c.Federation.BundleEndpoint.Address.IP.String())
				require.Equal(t, 8443, c.Federation.BundleEndpoint.Address.Port)
				require.Equal(t, 10*time.Minute, c.Federation.BundleEndpoint.RefreshHint)

				require.Nil(t, c.Federation.BundleEndpoint.ACME)
				require.NotNil(t, c.Federation.BundleEndpoint.DiskCertManager)
			},
		},
		{
			msg: "bundle endpoint has web profile with certs on disk and no file sync interval",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: bundleEndpointProfileHTTPSWebServingCertFileNoSyncIntervalTest(t),
				}
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c.Federation.BundleEndpoint.ACME)
				require.NotNil(t, c.Federation.BundleEndpoint.DiskCertManager)
			},
		},
		{
			msg: "bundle endpoint has empty web profile",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: bundleEndpointProfileEmptyHTTPSWebTest(t),
				}
			},
			expectError: true,
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "bundle endpoint has acme and profile",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: bundleEndpointProfileACMEAndProfileTest(t),
				}
			},
			expectError: true,
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "bundle endpoint has unknown profile",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: bundleEndpointProfileUnknownTest(t),
				}
			},
			expectError: true,
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "bundle endpoint does not have a default refresh hint",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: &bundleEndpointConfig{
						Address: "192.168.1.1",
						Port:    1337,
					},
				}
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, "192.168.1.1", c.Federation.BundleEndpoint.Address.IP.String())
				require.Equal(t, 1337, c.Federation.BundleEndpoint.Address.Port)
				require.Equal(t, 5*time.Minute, c.Federation.BundleEndpoint.RefreshHint)
			},
		},
		{
			msg: "bundle federates with section is parsed and configured correctly",
			input: func(c *Config) {
				c.Server.Federation = &federationConfig{
					FederatesWith: map[string]federatesWithConfig{
						"domain1.test": httpsSPIFFEConfigTest(t),
						"domain2.test": webPKIConfigTest(t),
					},
				}
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, map[spiffeid.TrustDomain]bundleClient.TrustDomainConfig{
					spiffeid.RequireTrustDomainFromString("domain1.test"): {
						EndpointURL: "https://192.168.1.1:1337",
						EndpointProfile: bundleClient.HTTPSSPIFFEProfile{
							EndpointSPIFFEID: spiffeid.RequireFromString("spiffe://domain1.test/bundle/endpoint"),
						},
					},
					spiffeid.RequireTrustDomainFromString("domain2.test"): {
						EndpointURL:     "https://192.168.1.1:1337",
						EndpointProfile: bundleClient.HTTPSWebProfile{},
					},
				}, c.Federation.FederatesWith)
			},
		},
		{
			msg: "federates_with bootstrap_bundle_path is parsed for https_spiffe",
			input: func(c *Config) {
				cfg := httpsSPIFFEConfigTest(t)
				cfg.BootstrapBundlePath = "/etc/spire/domain1.pem"
				c.Server.Federation = &federationConfig{
					FederatesWith: map[string]federatesWithConfig{
						"domain1.test": cfg,
					},
				}
			},
			test: func(t *testing.T, c *server.Config) {
				got := c.Federation.FederatesWith[spiffeid.RequireTrustDomainFromString("domain1.test")]
				require.Equal(t, "/etc/spire/domain1.pem", got.BootstrapBundlePath)
				require.Equal(t, bundleClient.BootstrapBundleFormatPEM, got.BootstrapBundleFormat)
			},
		},
		{
			msg: "federates_with bootstrap_bundle_path is rejected for https_web",
			input: func(c *Config) {
				cfg := webPKIConfigTest(t)
				cfg.BootstrapBundlePath = "/etc/spire/domain2.pem"
				c.Server.Federation = &federationConfig{
					FederatesWith: map[string]federatesWithConfig{
						"domain2.test": cfg,
					},
				}
			},
			expectError: true,
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "federates_with bootstrap_bundle_path is rejected for a non-self-serving endpoint",
			input: func(c *Config) {
				cfg := httpsSPIFFEConfigTest(t)
				cfg.BootstrapBundlePath = "/etc/spire/domain1.pem"
				c.Server.Federation = &federationConfig{
					FederatesWith: map[string]federatesWithConfig{
						"other.test": cfg,
					},
				}
			},
			expectError: true,
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "federates_with bootstrap_bundle_format without path is rejected",
			input: func(c *Config) {
				cfg := httpsSPIFFEConfigTest(t)
				cfg.BootstrapBundleFormat = bundleClient.BootstrapBundleFormatSPIFFE
				c.Server.Federation = &federationConfig{
					FederatesWith: map[string]federatesWithConfig{
						"domain1.test": cfg,
					},
				}
			},
			expectError: true,
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "federates_with bootstrap_bundle_format must be pem or spiffe",
			input: func(c *Config) {
				cfg := httpsSPIFFEConfigTest(t)
				cfg.BootstrapBundlePath = "/etc/spire/domain1.pem"
				cfg.BootstrapBundleFormat = "der"
				c.Server.Federation = &federationConfig{
					FederatesWith: map[string]federatesWithConfig{
						"domain1.test": cfg,
					},
				}
			},
			expectError: true,
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "default_x509_svid_ttl is correctly parsed",
			input: func(c *Config) {
				c.Server.DefaultX509SVIDTTL = "2m"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, 2*time.Minute, c.X509SVIDTTL)
			},
		},
		{
			msg: "default_jwt_svid_ttl is correctly parsed",
			input: func(c *Config) {
				c.Server.DefaultJWTSVIDTTL = "3m"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, 3*time.Minute, c.JWTSVIDTTL)
			},
		},
		{
			msg: "default_wit_svid_ttl is correctly parsed",
			input: func(c *Config) {
				c.Server.Experimental.DefaultWITSVIDTTL = "4m"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, 4*time.Minute, c.WITSVIDTTL)
			},
		},
		{
			msg:   "default_wit_svid_ttl defaults when unset",
			input: func(c *Config) {},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, credtemplate.DefaultWITSVIDTTL, c.WITSVIDTTL)
			},
		},
		{
			msg:   "WIT-SVIDs are disabled by default",
			input: func(c *Config) {},
			test: func(t *testing.T, c *server.Config) {
				require.True(t, c.DisableWITSVIDs)
			},
		},
		{
			msg: "enable_wit_svids enables WIT-SVIDs",
			input: func(c *Config) {
				c.Server.Experimental.EnableWITSVIDs = true
			},
			test: func(t *testing.T, c *server.Config) {
				require.False(t, c.DisableWITSVIDs)
			},
		},
		{
			msg:         "invalid default_x509_svid_ttl returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.DefaultX509SVIDTTL = "b"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:         "invalid default_jwt_svid_ttl returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.DefaultJWTSVIDTTL = "b"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:         "invalid default_wit_svid_ttl returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.Experimental.DefaultWITSVIDTTL = "b"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "ca_key_type and jwt_key_type are set as default",
			input: func(c *Config) {
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, keymanager.ECP384, c.CAKeyType)
				require.Equal(t, keymanager.ECP384, c.JWTKeyType)
			},
		},
		{
			msg: "rsa-2048 ca_key_type is correctly parsed and is set as default for jwt key",
			input: func(c *Config) {
				c.Server.CAKeyType = "rsa-2048"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, keymanager.RSA2048, c.CAKeyType)
				require.Equal(t, keymanager.RSA2048, c.JWTKeyType)
			},
		},
		{
			msg: "rsa-4096 ca_key_type is correctly parsed and is set as default for jwt key",
			input: func(c *Config) {
				c.Server.CAKeyType = "rsa-4096"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, keymanager.RSA4096, c.CAKeyType)
				require.Equal(t, keymanager.RSA4096, c.JWTKeyType)
			},
		},
		{
			msg: "ec-p256 ca_key_type is correctly parsed and is set as default for jwt key",
			input: func(c *Config) {
				c.Server.CAKeyType = "ec-p256"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, keymanager.ECP256, c.CAKeyType)
				require.Equal(t, keymanager.ECP256, c.JWTKeyType)
			},
		},
		{
			msg: "ec-p384 ca_key_type is correctly parsed and is set as default for jwt key",
			input: func(c *Config) {
				c.Server.CAKeyType = "ec-p384"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, keymanager.ECP384, c.CAKeyType)
				require.Equal(t, keymanager.ECP384, c.JWTKeyType)
			},
		},
		{
			msg: "ml-dsa-65 ca_key_type is correctly parsed and is set as default for jwt key",
			input: func(c *Config) {
				c.Server.CAKeyType = "ml-dsa-65"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, keymanager.MLDSA65, c.CAKeyType)
				require.Equal(t, keymanager.MLDSA65, c.JWTKeyType)
			},
		},
		{
			msg: "ml-dsa-44 jwt_key_type overrides ml-dsa-87 ca_key_type",
			input: func(c *Config) {
				c.Server.CAKeyType = "ml-dsa-87"
				c.Server.JWTKeyType = "ml-dsa-44"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, keymanager.MLDSA87, c.CAKeyType)
				require.Equal(t, keymanager.MLDSA44, c.JWTKeyType)
			},
		},
		{
			msg:         "unsupported ca_key_type is rejected",
			expectError: true,
			input: func(c *Config) {
				c.Server.CAKeyType = "rsa-1024"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "rsa-2048 jwt_key_type is correctly parsed and ca_key_type is unspecified",
			input: func(c *Config) {
				c.Server.JWTKeyType = "rsa-2048"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, keymanager.ECP384, c.CAKeyType)
				require.Equal(t, keymanager.RSA2048, c.JWTKeyType)
			},
		},
		{
			msg: "rsa-4096 jwt_key_type is correctly parsed and ca_key_type is unspecified",
			input: func(c *Config) {
				c.Server.JWTKeyType = "rsa-4096"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, keymanager.ECP384, c.CAKeyType)
				require.Equal(t, keymanager.RSA4096, c.JWTKeyType)
			},
		},
		{
			msg: "ec-p256 jwt_key_type is correctly parsed and ca_key_type is unspecified",
			input: func(c *Config) {
				c.Server.JWTKeyType = "ec-p256"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, keymanager.ECP384, c.CAKeyType)
				require.Equal(t, keymanager.ECP256, c.JWTKeyType)
			},
		},
		{
			msg: "ec-p384 jwt_key_type is correctly parsed and ca_key_type is unspecified",
			input: func(c *Config) {
				c.Server.JWTKeyType = "ec-p384"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, keymanager.ECP384, c.CAKeyType)
				require.Equal(t, keymanager.ECP384, c.JWTKeyType)
			},
		},
		{
			msg:         "unsupported jwt_key_type is rejected",
			expectError: true,
			input: func(c *Config) {
				c.Server.JWTKeyType = "rsa-1024"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "override jwt_key_type from the default ca_key_type",
			input: func(c *Config) {
				c.Server.CAKeyType = "rsa-2048"
				c.Server.JWTKeyType = "ec-p256"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, keymanager.RSA2048, c.CAKeyType)
				require.Equal(t, keymanager.ECP256, c.JWTKeyType)
			},
		},
		{
			msg: "ca_ttl is correctly parsed",
			input: func(c *Config) {
				c.Server.CATTL = "1h"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, time.Hour, c.CATTL)
			},
		},
		{
			msg: "ca_activation_delay is correctly parsed",
			input: func(c *Config) {
				c.Server.CAActivationDelay = "4h"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, 4*time.Hour, c.CAActivationDelay)
			},
		},
		{
			msg:         "non-positive ca_activation_delay returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.CAActivationDelay = "0s"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:         "invalid ca_ttl returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.CATTL = "b"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "ca_subject is defaulted when unset",
			input: func(c *Config) {
				c.Server.CASubject = nil
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, credtemplate.DefaultX509CASubject(), c.CASubject)
			},
		},
		{
			msg: "ca_subject is defaulted when set but empty",
			input: func(c *Config) {
				c.Server.CASubject = &caSubjectConfig{}
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, credtemplate.DefaultX509CASubject(), c.CASubject)
			},
		},
		{
			msg: "ca_subject is overridable",
			input: func(c *Config) {
				c.Server.CASubject = &caSubjectConfig{
					Organization: []string{"foo"},
					Country:      []string{"us"},
					CommonName:   "bar",
				}
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, pkix.Name{
					Organization: []string{"foo"},
					Country:      []string{"us"},
					CommonName:   "bar",
				}, c.CASubject)
			},
		},
		{
			msg: "attestation rate limit is on by default",
			input: func(c *Config) {
			},
			test: func(t *testing.T, c *server.Config) {
				require.True(t, c.RateLimit.Attestation)
			},
		},
		{
			msg: "attestation rate limits can be explicitly disabled",
			input: func(c *Config) {
				value := false
				c.Server.RateLimit.Attestation = &value
			},
			test: func(t *testing.T, c *server.Config) {
				require.False(t, c.RateLimit.Attestation)
			},
		},
		{
			msg: "attestation rate limits can be explicitly enabled",
			input: func(c *Config) {
				value := true
				c.Server.RateLimit.Attestation = &value
			},
			test: func(t *testing.T, c *server.Config) {
				require.True(t, c.RateLimit.Attestation)
			},
		},
		{
			msg: "signing rate limit is on by default",
			input: func(c *Config) {
			},
			test: func(t *testing.T, c *server.Config) {
				require.True(t, c.RateLimit.Signing)
			},
		},
		{
			msg: "signing rate limit can be explicitly disabled",
			input: func(c *Config) {
				value := false
				c.Server.RateLimit.Signing = &value
			},
			test: func(t *testing.T, c *server.Config) {
				require.False(t, c.RateLimit.Signing)
			},
		},
		{
			msg: "signing rate limit can be explicitly enabled",
			input: func(c *Config) {
				value := true
				c.Server.RateLimit.Signing = &value
			},
			test: func(t *testing.T, c *server.Config) {
				require.True(t, c.RateLimit.Signing)
			},
		},
		{
			msg: "warn_on_long_trust_domain",
			input: func(c *Config) {
				c.Server.TrustDomain = strings.Repeat("a", 256)
			},
			logOptions: assertLogsContainEntries([]spiretest.LogEntry{
				{
					Data:  map[string]any{"trust_domain": strings.Repeat("a", 256)},
					Level: logrus.WarnLevel,
					Message: "Configured trust domain name should be less than 255 characters to be " +
						"SPIFFE compliant; a longer trust domain name may impact interoperability",
				},
			}),
			test: func(t *testing.T, c *server.Config) {
				assert.NotNil(t, c)
			},
		},
		{
			msg: "health_checks check_interval is correctly parsed",
			input: func(c *Config) {
				c.HealthChecks.RawCheckInterval = "30s"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, 30*time.Second, c.HealthChecks.CheckInterval)
			},
		},
		{
			msg:         "invalid health_checks check_interval returns an error",
			expectError: true,
			input: func(c *Config) {
				c.HealthChecks.RawCheckInterval = "b"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg:         "health_checks ready_path without a leading slash returns an error",
			expectError: true,
			input: func(c *Config) {
				c.HealthChecks.ListenerEnabled = true
				c.HealthChecks.ReadyPath = "ready"
			},
			test: func(t *testing.T, c *server.Config) {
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
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "health_checks paths are not checked when the listener is disabled",
			input: func(c *Config) {
				c.HealthChecks.ReadyPath = "ready"
			},
			test: func(t *testing.T, c *server.Config) {
				require.NotNil(t, c)
			},
		},
		{
			msg: "cache_reload_interval is correctly parsed",
			input: func(c *Config) {
				c.Server.Experimental.CacheReloadInterval = "1m"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, time.Minute, c.CacheReloadInterval)
			},
		},
		{
			msg:         "invalid cache_reload_interval returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.Experimental.CacheReloadInterval = "b"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "full_cache_reload_interval is correctly parsed",
			input: func(c *Config) {
				c.Server.Experimental.FullCacheReloadInterval = "1h"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, time.Hour, c.FullCacheReloadInterval)
			},
		},
		{
			msg:         "invalid full_cache_reload_interval returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.Experimental.FullCacheReloadInterval = "c"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "prune_events_older_than is correctly parsed",
			input: func(c *Config) {
				c.Server.Experimental.PruneEventsOlderThan = "1m"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, time.Minute, c.PruneEventsOlderThan)
			},
		},
		{
			msg:         "invalid prune_events_older_than returns an error",
			expectError: true,
			input: func(c *Config) {
				c.Server.Experimental.PruneEventsOlderThan = "b"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c)
			},
		},
		{
			msg: "sql_transaction_timeout is correctly parsed",
			input: func(c *Config) {
				c.Server.Experimental.SQLTransactionTimeout = "1m"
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
									Message: "experimental.sql_transaction_timeout is deprecated, use experimental.event_timeout instead",
									Data: logrus.Fields{
										telemetry.Alert:     "true",
										telemetry.AlertType: telemetry.DeprecatedConfigAlertType,
									},
								},
							})
						})
						return nil
					},
				}
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, time.Minute, c.EventTimeout)
			},
		},
		{
			msg: "event_timeout is correctly parsed",
			input: func(c *Config) {
				c.Server.Experimental.EventTimeout = "1m"
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, time.Minute, c.EventTimeout)
			},
		},
		{
			msg: "agent sync audit filtering is enabled",
			input: func(c *Config) {
				c.Server.AuditLogExcludeAgentSync = true
			},
			test: func(t *testing.T, c *server.Config) {
				require.True(t, c.AuditLogExcludeAgentSync)
			},
		},
		{
			msg:   "agent sync audit filtering is disabled by default",
			input: func(*Config) {},
			test: func(t *testing.T, c *server.Config) {
				require.False(t, c.AuditLogExcludeAgentSync)
			},
		},
		{
			msg: "audit_log_enabled is enabled",
			input: func(c *Config) {
				c.Server.AuditLogEnabled = true
			},
			test: func(t *testing.T, c *server.Config) {
				require.True(t, c.AuditLogEnabled)
			},
		},
		{
			msg: "audit_log_enabled is disabled",
			input: func(c *Config) {
				c.Server.AuditLogEnabled = false
			},
			test: func(t *testing.T, c *server.Config) {
				require.False(t, c.AuditLogEnabled)
			},
		},
		{
			msg: "proxy_protocol_trusted_cidrs is set",
			input: func(c *Config) {
				c.Server.ProxyProtocolTrustedCIDRs = []string{"10.0.0.0/8", "172.16.0.0/12"}
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, []string{"10.0.0.0/8", "172.16.0.0/12"}, c.ProxyProtocolTrustedCIDRs)
			},
		},
		{
			msg: "proxy_protocol_trusted_cidrs is empty",
			input: func(c *Config) {
				c.Server.ProxyProtocolTrustedCIDRs = nil
			},
			test: func(t *testing.T, c *server.Config) {
				require.Empty(t, c.ProxyProtocolTrustedCIDRs)
			},
		},
		{
			msg: "admin IDs are set",
			input: func(c *Config) {
				c.Server.AdminIDs = []string{
					"spiffe://example.org/my/admin1",
					"spiffe://example.org/my/admin2",
				}
			},
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, []spiffeid.ID{
					spiffeid.RequireFromString("spiffe://example.org/my/admin1"),
					spiffeid.RequireFromString("spiffe://example.org/my/admin2"),
				}, c.AdminIDs)
			},
		},
		{
			msg: "admin ID of foreign trust domain",
			input: func(c *Config) {
				c.Server.AdminIDs = []string{
					"spiffe://otherdomain.test/my/admin",
				}
			},
			expectError: false,
			test: func(t *testing.T, c *server.Config) {
				require.Equal(t, []spiffeid.ID{
					spiffeid.RequireFromString("spiffe://otherdomain.test/my/admin"),
				}, c.AdminIDs)
			},
		},
		{
			msg:   "require PQ KEM is disabled (default)",
			input: func(c *Config) {},
			test: func(t *testing.T, c *server.Config) {
				require.False(t, c.TLSPolicy.RequirePQKEM)
			},
		},
		{
			msg: "require PQ KEM is enabled",
			input: func(c *Config) {
				c.Server.Experimental.RequirePQKEM = true
			},
			test: func(t *testing.T, c *server.Config) {
				require.True(t, c.TLSPolicy.RequirePQKEM)
			},
		},
		{
			msg:   "TLS config is omitted by default",
			input: func(c *Config) {},
			test: func(t *testing.T, c *server.Config) {
				require.Nil(t, c.TLSPolicy.TLSCfg)
			},
		},
		{
			msg: "TLS config is configured",
			input: func(c *Config) {
				c.Server.TLSConfig = &tlspolicy.TLSConfig{
					MinTLSVersion:    "VersionTLS13",
					CipherSuites:     []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
					CurvePreferences: []string{"X25519", "secp256r1"},
				}
			},
			test: func(t *testing.T, c *server.Config) {
				require.NotNil(t, c.TLSPolicy.TLSCfg)
				require.Equal(t, uint16(tls.VersionTLS13), c.TLSPolicy.TLSCfg.MinTLSVersion)
				require.Nil(t, c.TLSPolicy.TLSCfg.CipherSuites)
				require.Equal(t, []tls.CurveID{
					tls.X25519,
					tls.CurveP256,
				}, c.TLSPolicy.TLSCfg.CurvePreferences)
			},
		},
	}
	cases = append(cases, newServerConfigCasesOS(t)...)

	for _, testCase := range cases {
		input := defaultValidConfig()

		testCase.input(input)

		t.Run(testCase.msg, func(t *testing.T) {
			var logOpts []log.Option
			if testCase.logOptions != nil {
				logOpts = testCase.logOptions(t)
			}

			sc, err := NewServerConfig(input, logOpts, false)
			switch {
			case testCase.expectErrorContains != "":
				require.ErrorContains(t, err, testCase.expectErrorContains)
			case testCase.expectError:
				require.Error(t, err)
			default:
				require.NoError(t, err)
			}

			testCase.test(t, sc)
		})
	}
}

func TestCAActivationDelayConfig(t *testing.T) {
	for _, tt := range []struct {
		name        string
		delay       string
		endpoint    bool
		refreshHint string
		want        time.Duration
		wantErr     string
	}{
		{name: "unset"},
		{name: "invalid duration", delay: "invalid", wantErr: "could not parse ca_activation_delay"},
		{name: "negative", delay: "-1h", wantErr: "ca_activation_delay must be at least 1h"},
		{name: "zero", delay: "0s", wantErr: "ca_activation_delay must be at least 1h"},
		{name: "below minimum", delay: "59m59s", wantErr: "ca_activation_delay must be at least 1h"},
		{name: "minimum without endpoint", delay: "1h", want: time.Hour},
		{name: "minimum with default hint", delay: "1h", endpoint: true, want: time.Hour},
		{name: "below hint", delay: "1h", endpoint: true, refreshHint: "2h", wantErr: "ca_activation_delay must be greater than the bundle endpoint refresh_hint"},
		{name: "equal to hint", delay: "2h", endpoint: true, refreshHint: "2h", wantErr: "ca_activation_delay must be greater than the bundle endpoint refresh_hint"},
		{name: "above hint", delay: "2h1s", endpoint: true, refreshHint: "2h", want: 2*time.Hour + time.Second},
		{name: "unset with long hint", endpoint: true, refreshHint: "2h"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := defaultValidConfig()
			require.NoError(t, hcl.Decode(c, `server { ca_activation_delay = "`+tt.delay+`" }`))
			if tt.endpoint {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: &bundleEndpointConfig{
						Address:     "127.0.0.1",
						Port:        8443,
						RefreshHint: tt.refreshHint,
					},
				}
			}
			sc, err := NewServerConfig(c, nil, false)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, sc.CAActivationDelay)
		})
	}
}

func TestParseTLSConfigFromHCL(t *testing.T) {
	const configString = `
server {
    bind_address = "0.0.0.0"
    bind_port = "8081"
    trust_domain = "example.org"
    data_dir = "."
    log_level = "INFO"
    tls_config {
        min_tls_version = "VersionTLS13"
        cipher_suites = [
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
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

	require.NotNil(t, c.Server.TLSConfig)
	require.Equal(t, "VersionTLS13", c.Server.TLSConfig.MinTLSVersion)
	require.Equal(t, []string{
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	}, c.Server.TLSConfig.CipherSuites)
	require.Equal(t, []string{"X25519MLKEM768", "X25519", "secp256r1"}, c.Server.TLSConfig.CurvePreferences)
	require.True(t, c.Server.Experimental.RequirePQKEM)

	sc, err := NewServerConfig(c, nil, false)
	require.NoError(t, err)
	require.True(t, sc.TLSPolicy.RequirePQKEM)
	require.NotNil(t, sc.TLSPolicy.TLSCfg)
	require.Equal(t, uint16(tls.VersionTLS13), sc.TLSPolicy.TLSCfg.MinTLSVersion)
	require.Nil(t, sc.TLSPolicy.TLSCfg.CipherSuites)
	require.Equal(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}, sc.TLSPolicy.TLSCfg.CurvePreferences)
}

// defaultValidConfig returns the bare minimum config required to
// pass validation etc
func defaultValidConfig() *Config {
	c := defaultConfig()

	c.Server.DataDir = "."
	c.Server.TrustDomain = "example.org"

	c.Plugins = &ast.ObjectList{}

	return c
}

func TestValidateConfig(t *testing.T) {
	testCases := []struct {
		name        string
		applyConf   func(*Config)
		expectedErr string
	}{
		{
			name:        "server section must be configured",
			applyConf:   func(c *Config) { c.Server = nil },
			expectedErr: "server section must be configured",
		},
		{
			name:        "bind_address must be configured",
			applyConf:   func(c *Config) { c.Server.BindAddress = "" },
			expectedErr: "bind_address and bind_port must be configured",
		},
		{
			name:        "bind_port must be configured",
			applyConf:   func(c *Config) { c.Server.BindPort = 0 },
			expectedErr: "bind_address and bind_port must be configured",
		},
		{
			name:        "trust_domain must be configured",
			applyConf:   func(c *Config) { c.Server.TrustDomain = "" },
			expectedErr: "trust_domain must be configured",
		},
		{
			name:        "data_dir must be configured",
			applyConf:   func(c *Config) { c.Server.DataDir = "" },
			expectedErr: "data_dir must be configured",
		},
		{
			name:        "plugins section must be configured",
			applyConf:   func(c *Config) { c.Plugins = nil },
			expectedErr: "plugins section must be configured",
		},
		{
			name: "log_file_rotation requires log_file",
			applyConf: func(c *Config) {
				c.Server.LogFileRotation = &log.RotationConfig{MaxSizeMB: new(10)}
			},
			expectedErr: "log_file must be configured to use log_file_rotation",
		},
		{
			name: "log_file_rotation max_size_mb must not be negative",
			applyConf: func(c *Config) {
				c.Server.LogFile = "foo"
				c.Server.LogFileRotation = &log.RotationConfig{MaxSizeMB: new(-1)}
			},
			expectedErr: "invalid log_file_rotation configuration: max_size_mb (-1) must not be negative",
		},
		{
			name: "log_file_rotation max_files must not be negative",
			applyConf: func(c *Config) {
				c.Server.LogFile = "foo"
				c.Server.LogFileRotation = &log.RotationConfig{MaxFiles: new(-1)}
			},
			expectedErr: "invalid log_file_rotation configuration: max_files (-1) must not be negative",
		},
		{
			name: "if ACME is used, federation.bundle_endpoint.acme.domain_name must be configured",
			applyConf: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: &bundleEndpointConfig{
						ACME: &bundleEndpointACMEConfig{},
					},
				}
			},
			expectedErr: "federation.bundle_endpoint.acme.domain_name must be configured",
		},
		{
			name: "if ACME is used, federation.bundle_endpoint.acme.email must be configured",
			applyConf: func(c *Config) {
				c.Server.Federation = &federationConfig{
					BundleEndpoint: &bundleEndpointConfig{
						ACME: &bundleEndpointACMEConfig{
							DomainName: "domain-name",
						},
					},
				}
			},
			expectedErr: "federation.bundle_endpoint.acme.email must be configured",
		},
		{
			name: "bundle_endpoint_url must be configured if federates_with is configured",
			applyConf: func(c *Config) {
				federatesWith := make(map[string]federatesWithConfig)
				federatesWith["domain.test"] = federatesWithConfig{}
				c.Server.Federation = &federationConfig{
					FederatesWith: federatesWith,
				}
			},
			expectedErr: "federation.federates_with[\"domain.test\"].bundle_endpoint_url must be configured",
		},
		{
			name: "bundle_endpoint_url must use the HTTPS protocol",
			applyConf: func(c *Config) {
				federatesWith := make(map[string]federatesWithConfig)
				federatesWith["domain.test"] = federatesWithConfig{
					BundleEndpointURL: "http://example.org/test",
				}
				c.Server.Federation = &federationConfig{
					FederatesWith: federatesWith,
				}
			},
			expectedErr: `federation.federates_with["domain.test"].bundle_endpoint_url must use the HTTPS protocol; URL found: "http://example.org/test"`,
		},
		{
			name: "can't set both sql_transaction_timeout and event_timeout",
			applyConf: func(c *Config) {
				c.Server.Experimental.EventTimeout = "1h"
				c.Server.Experimental.SQLTransactionTimeout = "1h"
			},
			expectedErr: "both experimental sql_transaction_timeout and event_timeout set, only set event_timeout",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			conf := defaultValidConfig()
			testCase.applyConf(conf)
			err := validateConfig(conf)
			if testCase.expectedErr != "" {
				assert.ErrorContains(t, err, testCase.expectedErr)
			} else {
				require.NoError(t, err)
			}
		})
	}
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
			msg:      "in server block",
			confFile: "server_bad_server_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "server",
					keys:    "unknown_option1,unknown_option2",
				},
			},
		},
		{
			msg:      "in nested log_file_rotation block",
			confFile: "server_bad_nested_log_file_rotation_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "log_file_rotation",
					keys:    "unknown_option1,unknown_option2",
				},
			},
		},
		{
			msg:      "in nested ca_subject block",
			confFile: "server_bad_nested_ca_subject_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "ca_subject",
					keys:    "unknown_option1,unknown_option2",
				},
			},
		},
		{
			msg:      "in ratelimit block",
			confFile: "server_bad_ratelimit_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "ratelimit",
					keys:    "unknown_option1,unknown_option2",
				},
			},
		},
		// TODO: Re-enable unused key detection for experimental config. See
		// https://github.com/spiffe/spire/issues/1101 for more information
		//
		// {
		//	msg:            "in nested experimental block",
		//	confFile: "/server_bad_nested_experimental_block.conf",
		//	expectedLogEntries: []logEntry{
		//		{
		//			section: "experimental",
		//			keys: 		"unknown_option1,unknown_option2",
		//		},
		//	},
		// },
		// {
		//	msg:            "in nested federation block",
		//	confFile: "/server_bad_nested_federation_block.conf",
		//	expectedLogEntries: []logEntry{
		//		{
		//			section: "federation",
		//			keys: "unknown_option1,unknown_option2",
		//		},
		//	},
		// },
		{
			msg:      "in nested federation.bundle_endpoint block",
			confFile: "server_bad_nested_bundle_endpoint_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "bundle endpoint",
					keys:    "unknown_option1,unknown_option2",
				},
			},
		},
		{
			msg:      "in nested bundle_endpoint.acme block",
			confFile: "server_bad_nested_bundle_endpoint_acme_block.conf",
			expectedLogEntries: []logEntry{
				{
					section: "bundle endpoint ACME",
					keys:    "unknown_option1,unknown_option2",
				},
			},
		},
		// TODO: Re-enable unused key detection for experimental config. See
		// https://github.com/spiffe/spire/issues/1101 for more information
		//
		// {
		//	msg:      "in nested federates_with block",
		//	confFile: "server_bad_nested_federates_with_block.conf",
		//	expectedLogEntries: []logEntry{
		//		{
		//			section: `federates_with "test1"`,
		//			keys:    "unknown_option1,unknown_option2",
		//		},
		//		{
		//			section: `federates_with "test2"`,
		//			keys:    "unknown_option1,unknown_option2",
		//		},
		//	},
		// },
		// {
		//	msg:            "in telemetry block",
		//	confFile: "/server_and_agent_bad_telemetry_block.conf",
		//	expectedLogEntries: []logEntry{
		//		{
		//			section: "telemetry",
		//			keys: "unknown_option1,unknown_option2",
		//		},
		//	},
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

// TestLogOptions verifies the log options given to newAgentConfig are applied, and are overridden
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

	serverConfig, err := NewServerConfig(defaultValidConfig(), logOptions, false)
	require.NoError(t, err)

	logger := serverConfig.Log.(*log.Logger).Logger

	// defaultConfig() sets level to info,  which should override DEBUG set above
	require.Equal(t, logrus.InfoLevel, logger.Level)

	// JSON Formatter and output file should be set from above
	require.IsType(t, &logrus.JSONFormatter{}, logger.Formatter)
	require.Equal(t, fd.Name(), logger.Out.(*log.ReopenableFile).Name())
}

func TestHasCompatibleTTLs(t *testing.T) {
	cases := []struct {
		msg                      string
		caTTL                    time.Duration
		x509SvidTTL              time.Duration
		jwtSvidTTL               time.Duration
		hasCompatibleSvidTTL     bool
		hasCompatibleX509SvidTTL bool
		hasCompatibleJwtSvidTTL  bool
	}{
		{
			msg:                      "All values are default values",
			caTTL:                    0,
			x509SvidTTL:              0,
			jwtSvidTTL:               0,
			hasCompatibleX509SvidTTL: true,
			hasCompatibleJwtSvidTTL:  true,
		},
		{
			msg:                      "ca_ttl is large enough for all default SVID TTL",
			caTTL:                    time.Hour * 7,
			x509SvidTTL:              0,
			jwtSvidTTL:               0,
			hasCompatibleX509SvidTTL: true,
			hasCompatibleJwtSvidTTL:  true,
		},
		{
			msg:                      "ca_ttl is not large enough for the default SVID TTL",
			caTTL:                    time.Minute * 1,
			x509SvidTTL:              0,
			jwtSvidTTL:               0,
			hasCompatibleX509SvidTTL: false,
			hasCompatibleJwtSvidTTL:  false,
		},
		{
			msg:                      "default_x509_svid_ttl is small enough for the default CA TTL",
			caTTL:                    0,
			x509SvidTTL:              time.Hour * 3,
			jwtSvidTTL:               0,
			hasCompatibleSvidTTL:     true,
			hasCompatibleX509SvidTTL: true,
			hasCompatibleJwtSvidTTL:  true,
		},
		{
			msg:                      "default_x509_svid_ttl is not small enough for the default CA TTL",
			caTTL:                    0,
			x509SvidTTL:              time.Hour * 24,
			jwtSvidTTL:               0,
			hasCompatibleSvidTTL:     true,
			hasCompatibleX509SvidTTL: false,
			hasCompatibleJwtSvidTTL:  true,
		},
		{
			msg:                      "default_x509_svid_ttl is small enough for the configured CA TTL",
			caTTL:                    time.Hour * 24,
			x509SvidTTL:              time.Hour * 1,
			jwtSvidTTL:               0,
			hasCompatibleSvidTTL:     true,
			hasCompatibleX509SvidTTL: true,
			hasCompatibleJwtSvidTTL:  true,
		},
		{
			msg:                      "default_x509_svid_ttl is not small enough for the configured CA TTL",
			caTTL:                    time.Hour * 24,
			x509SvidTTL:              time.Hour * 23,
			jwtSvidTTL:               0,
			hasCompatibleSvidTTL:     true,
			hasCompatibleX509SvidTTL: false,
			hasCompatibleJwtSvidTTL:  true,
		},
		{
			msg:                      "default_x509_svid_ttl is larger than the configured CA TTL",
			caTTL:                    time.Hour * 24,
			x509SvidTTL:              time.Hour * 25,
			jwtSvidTTL:               0,
			hasCompatibleSvidTTL:     true,
			hasCompatibleX509SvidTTL: false,
			hasCompatibleJwtSvidTTL:  true,
		},
		{
			msg:                      "default_x509_svid_ttl is small enough for the configured CA TTL but larger than the max",
			caTTL:                    time.Hour * 24 * 7 * 4 * 6, // Six months
			x509SvidTTL:              time.Hour * 24 * 7 * 2,     // Two weeks,
			jwtSvidTTL:               0,
			hasCompatibleSvidTTL:     true,
			hasCompatibleX509SvidTTL: false,
			hasCompatibleJwtSvidTTL:  true,
		},
		{
			msg:                      "default_jwt_svid_ttl is small enough for the default CA TTL",
			caTTL:                    0,
			x509SvidTTL:              0,
			jwtSvidTTL:               time.Hour * 3,
			hasCompatibleSvidTTL:     true,
			hasCompatibleX509SvidTTL: true,
			hasCompatibleJwtSvidTTL:  true,
		},
		{
			msg:                      "default_jwt_svid_ttl is not small enough for the default CA TTL",
			caTTL:                    0,
			x509SvidTTL:              0,
			jwtSvidTTL:               time.Hour * 24,
			hasCompatibleSvidTTL:     true,
			hasCompatibleX509SvidTTL: true,
			hasCompatibleJwtSvidTTL:  false,
		},
		{
			msg:                      "default_jwt_svid_ttl is small enough for the configured CA TTL",
			caTTL:                    time.Hour * 24,
			x509SvidTTL:              0,
			jwtSvidTTL:               time.Hour * 1,
			hasCompatibleSvidTTL:     true,
			hasCompatibleX509SvidTTL: true,
			hasCompatibleJwtSvidTTL:  true,
		},
		{
			msg:                      "default_jwt_svid_ttl is not small enough for the configured CA TTL",
			caTTL:                    time.Hour * 24,
			x509SvidTTL:              0,
			jwtSvidTTL:               time.Hour * 23,
			hasCompatibleSvidTTL:     true,
			hasCompatibleX509SvidTTL: true,
			hasCompatibleJwtSvidTTL:  false,
		},
		{
			msg:                      "default_jwt_svid_ttl is larger than the configured CA TTL",
			caTTL:                    time.Hour * 24,
			x509SvidTTL:              0,
			jwtSvidTTL:               time.Hour * 25,
			hasCompatibleSvidTTL:     true,
			hasCompatibleX509SvidTTL: true,
			hasCompatibleJwtSvidTTL:  false,
		},
		{
			msg:                      "default_jwt_svid_ttl is small enough for the configured CA TTL but larger than the max",
			caTTL:                    time.Hour * 24 * 7 * 4 * 6, // Six months
			x509SvidTTL:              0,
			jwtSvidTTL:               time.Hour * 24 * 7 * 2, // Two weeks
			hasCompatibleSvidTTL:     true,
			hasCompatibleX509SvidTTL: true,
			hasCompatibleJwtSvidTTL:  false,
		},
		{
			msg:                      "all default svid_ttls are small enough for the configured CA TTL",
			caTTL:                    time.Hour * 24,
			x509SvidTTL:              time.Hour * 1,
			jwtSvidTTL:               time.Hour * 1,
			hasCompatibleSvidTTL:     true,
			hasCompatibleX509SvidTTL: true,
			hasCompatibleJwtSvidTTL:  true,
		},
	}

	for _, testCase := range cases {
		if testCase.caTTL == 0 {
			testCase.caTTL = credtemplate.DefaultX509CATTL
		}
		if testCase.x509SvidTTL == 0 {
			testCase.x509SvidTTL = credtemplate.DefaultX509SVIDTTL
		}
		if testCase.jwtSvidTTL == 0 {
			testCase.jwtSvidTTL = credtemplate.DefaultJWTSVIDTTL
		}

		t.Run(testCase.msg, func(t *testing.T) {
			require.Equal(t, testCase.hasCompatibleX509SvidTTL, hasCompatibleTTL(testCase.caTTL, testCase.x509SvidTTL))
			require.Equal(t, testCase.hasCompatibleJwtSvidTTL, hasCompatibleTTL(testCase.caTTL, testCase.jwtSvidTTL))
		})
	}
}

func TestMaxSVIDTTL(t *testing.T) {
	for _, v := range []struct {
		caTTL  time.Duration
		expect string
	}{
		{
			caTTL:  10 * time.Second,
			expect: "1s",
		},
		{
			caTTL:  15 * time.Second,
			expect: "2s",
		},
		{
			caTTL:  10 * time.Minute,
			expect: "1m40s",
		},
		{
			caTTL:  22 * time.Minute,
			expect: "3m40s",
		},
		{
			caTTL:  24 * time.Hour,
			expect: "4h",
		},
		{
			caTTL:  0,
			expect: "4h",
		},
	} {
		if v.caTTL == 0 {
			v.caTTL = credtemplate.DefaultX509CATTL
		}

		assert.Equal(t, v.expect, printMaxSVIDTTL(v.caTTL))
	}
}

func TestMinCATTL(t *testing.T) {
	for _, v := range []struct {
		x509SVIDTTL time.Duration
		jwtSVIDTTL  time.Duration
		expect      string
	}{
		{
			x509SVIDTTL: 10 * time.Second,
			jwtSVIDTTL:  1 * time.Second,
			expect:      "1m",
		},
		{
			x509SVIDTTL: 15 * time.Second,
			jwtSVIDTTL:  1 * time.Second,
			expect:      "1m30s",
		},
		{
			x509SVIDTTL: 10 * time.Minute,
			jwtSVIDTTL:  1 * time.Second,
			expect:      "1h",
		},
		{
			x509SVIDTTL: 22 * time.Minute,
			jwtSVIDTTL:  1 * time.Second,
			expect:      "2h12m",
		},
		{
			x509SVIDTTL: 24 * time.Hour,
			jwtSVIDTTL:  1 * time.Second,
			expect:      "144h",
		},
		{
			x509SVIDTTL: 0,
			jwtSVIDTTL:  1 * time.Second,
			expect:      "6h",
		},

		{
			x509SVIDTTL: 1 * time.Second,
			jwtSVIDTTL:  10 * time.Second,
			expect:      "1m",
		},
		{
			x509SVIDTTL: 1 * time.Second,
			jwtSVIDTTL:  15 * time.Second,
			expect:      "1m30s",
		},
		{
			x509SVIDTTL: 1 * time.Second,
			jwtSVIDTTL:  10 * time.Minute,
			expect:      "1h",
		},
		{
			x509SVIDTTL: 1 * time.Second,
			jwtSVIDTTL:  22 * time.Minute,
			expect:      "2h12m",
		},
		{
			x509SVIDTTL: 1 * time.Second,
			jwtSVIDTTL:  24 * time.Hour,
			expect:      "144h",
		},
		{
			x509SVIDTTL: 1 * time.Second,
			jwtSVIDTTL:  0,
			expect:      "30m",
		},
	} {
		if v.x509SVIDTTL == 0 {
			v.x509SVIDTTL = credtemplate.DefaultX509SVIDTTL
		}
		if v.jwtSVIDTTL == 0 {
			v.jwtSVIDTTL = credtemplate.DefaultJWTSVIDTTL
		}

		// The expected value is the MinCATTL calculated from the largest of the available TTLs
		if v.x509SVIDTTL > v.jwtSVIDTTL {
			assert.Equal(t, v.expect, printMinCATTL(v.x509SVIDTTL))
		} else {
			assert.Equal(t, v.expect, printMinCATTL(v.jwtSVIDTTL))
		}
	}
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
		c, err := ParseFile("../../../../test/fixture/config/server_good_templated.conf", testCase.expandEnv)
		require.NoError(t, err)
		assert.Equal(t, testCase.expectedValue, c.Server.TrustDomain)
	}
}

func TestAgentTTL(t *testing.T) {
	for _, c := range []struct {
		agentTTL         string
		expectedDuration time.Duration
	}{
		{
			agentTTL:         "168h",
			expectedDuration: 168 * time.Hour,
		},
		{
			agentTTL:         "",
			expectedDuration: 0,
		},
	} {
		config := defaultValidConfig()
		config.Server.AgentTTL = c.agentTTL
		sconfig, err := NewServerConfig(config, []log.Option{}, false)
		require.NoError(t, err)
		assert.Equal(t, c.expectedDuration, sconfig.AgentTTL)
	}
}

func TestBundleEndpointServingCertFileSyncInterval(t *testing.T) {
	for _, tt := range []struct {
		name     string
		config   *bundleEndpointConfig
		expected string
	}{
		{
			name:     "file_sync_interval is used when set",
			config:   bundleEndpointProfileHTTPSWebServingCertFileTest(t),
			expected: "5m0s",
		},
		{
			name:     "file_sync_interval defaults to 1h when not set",
			config:   bundleEndpointProfileHTTPSWebServingCertFileNoSyncIntervalTest(t),
			expected: "1h0m0s",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log, hook := test.NewNullLogger()
			federationConfig := &server.FederationConfig{BundleEndpoint: &bundle.EndpointConfig{}}
			require.NoError(t, setBundleEndpointConfigProfile(tt.config, t.TempDir(), log, federationConfig))
			certManager := federationConfig.BundleEndpoint.DiskCertManager
			require.NotNil(t, certManager)

			// The cert manager does not expose its sync interval, but it logs
			// the interval when it starts watching the files. Start it with a
			// canceled context so that it returns right away.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			certManager.WatchFileChanges(ctx)

			spiretest.AssertLogsContainEntries(t, hook.AllEntries(), []spiretest.LogEntry{
				{
					Level:   logrus.InfoLevel,
					Message: "Started watching certificate files",
					Data:    logrus.Fields{"interval": tt.expected},
				},
			})
		})
	}
}

func bundleEndpointProfileACMEAndProfileTest(t *testing.T) *bundleEndpointConfig {
	configString := `address = "0.0.0.0"
        port = 8443
        refresh_hint = "10m"
	acme {
             domain_name = "example.org"
             email = "mail@example.org"
	}
        profile "https_web" {
	     acme {
                domain_name = "example.org"
                email = "mail@example.org"
	     }
        }`
	config := new(bundleEndpointConfig)
	require.NoError(t, hcl.Decode(config, configString))

	return config
}

func bundleEndpointProfileHTTPSWebServingCertFileTest(t *testing.T) *bundleEndpointConfig {
	configString := `address = "0.0.0.0"
        port = 8443
        refresh_hint = "10m"
        profile "https_web" {
        	serving_cert_file {
        		cert_file_path = "../../../../test/fixture/certs/svid.pem"
        		key_file_path = "../../../../test/fixture/certs/svid_key.pem"
        		file_sync_interval = "5m"
        	}
        }`
	config := new(bundleEndpointConfig)
	require.NoError(t, hcl.Decode(config, configString))

	return config
}

func bundleEndpointProfileHTTPSWebServingCertFileNoSyncIntervalTest(t *testing.T) *bundleEndpointConfig {
	configString := `address = "0.0.0.0"
        port = 8443
        refresh_hint = "10m"
        profile "https_web" {
        	serving_cert_file {
        		cert_file_path = "../../../../test/fixture/certs/svid.pem"
        		key_file_path = "../../../../test/fixture/certs/svid_key.pem"
        	}
        }`
	config := new(bundleEndpointConfig)
	require.NoError(t, hcl.Decode(config, configString))

	return config
}

func bundleEndpointProfileHTTPSWebACMETest(t *testing.T) *bundleEndpointConfig {
	configString := `address = "0.0.0.0"
        port = 8443
        refresh_hint = "10m"
        profile "https_web" {
	     acme {
                domain_name = "example.org"
                email = "mail@example.org"
	     }
        }`
	config := new(bundleEndpointConfig)
	require.NoError(t, hcl.Decode(config, configString))

	return config
}

func bundleEndpointProfileEmptyHTTPSWebTest(t *testing.T) *bundleEndpointConfig {
	configString := `address = "0.0.0.0"
        port = 8443
        refresh_hint = "10m"
        profile "https_web" {}`
	config := new(bundleEndpointConfig)
	require.NoError(t, hcl.Decode(config, configString))

	return config
}
func bundleEndpointProfileHTTPSSPIFFETest(t *testing.T) *bundleEndpointConfig {
	configString := `address = "0.0.0.0"
        port = 8443
        refresh_hint = "10m"
        profile "https_spiffe" {}`

	config := new(bundleEndpointConfig)
	require.NoError(t, hcl.Decode(config, configString))

	return config
}

func bundleEndpointProfileUnknownTest(t *testing.T) *bundleEndpointConfig {
	configString := `address = "0.0.0.0"
        port = 8443
        refresh_hint = "10m"
        profile "some_name" {}`

	config := new(bundleEndpointConfig)
	require.NoError(t, hcl.Decode(config, configString))

	return config
}

type unknownEndpointProfile struct{}

func (unknownEndpointProfile) Name() string { return "unknown" }

func TestValidateFederatesWithBootstrap(t *testing.T) {
	td := spiffeid.RequireTrustDomainFromString("domain1.test")
	spiffeCfg := &bundleClient.TrustDomainConfig{
		EndpointURL: "https://192.168.1.1:1337",
		EndpointProfile: bundleClient.HTTPSSPIFFEProfile{
			EndpointSPIFFEID: spiffeid.RequireFromString("spiffe://domain1.test/bundle/endpoint"),
		},
	}

	t.Run("ok", func(t *testing.T) {
		cfg := *spiffeCfg
		cfg.BootstrapBundlePath = "/etc/spire/domain1.pem"
		cfg.BootstrapBundleFormat = bundleClient.BootstrapBundleFormatPEM
		require.NoError(t, validateFederatesWithBootstrap(td, &cfg))
	})

	t.Run("https_web", func(t *testing.T) {
		cfg := &bundleClient.TrustDomainConfig{
			EndpointURL:           "https://192.168.1.1:1337",
			EndpointProfile:       bundleClient.HTTPSWebProfile{},
			BootstrapBundlePath:   "/etc/spire/domain1.pem",
			BootstrapBundleFormat: bundleClient.BootstrapBundleFormatPEM,
		}
		require.EqualError(t, validateFederatesWithBootstrap(td, cfg),
			"bootstrap_bundle_path is only supported with the https_spiffe bundle endpoint profile")
	})

	t.Run("unknown profile", func(t *testing.T) {
		cfg := &bundleClient.TrustDomainConfig{
			EndpointURL:           "https://192.168.1.1:1337",
			EndpointProfile:       unknownEndpointProfile{},
			BootstrapBundlePath:   "/etc/spire/domain1.pem",
			BootstrapBundleFormat: bundleClient.BootstrapBundleFormatPEM,
		}
		require.EqualError(t, validateFederatesWithBootstrap(td, cfg),
			"bootstrap_bundle_path is only supported with the https_spiffe bundle endpoint profile")
	})

	t.Run("non-self-serving", func(t *testing.T) {
		cfg := *spiffeCfg
		cfg.BootstrapBundlePath = "/etc/spire/domain1.pem"
		cfg.BootstrapBundleFormat = bundleClient.BootstrapBundleFormatPEM
		other := spiffeid.RequireTrustDomainFromString("other.test")
		require.EqualError(t, validateFederatesWithBootstrap(other, &cfg),
			"bootstrap_bundle_path is only supported when the endpoint SPIFFE ID is in the federated trust domain")
	})

	t.Run("format without path", func(t *testing.T) {
		cfg := *spiffeCfg
		cfg.BootstrapBundleFormat = bundleClient.BootstrapBundleFormatSPIFFE
		require.EqualError(t, validateFederatesWithBootstrap(td, &cfg),
			"bootstrap_bundle_format is set but bootstrap_bundle_path is empty")
	})

	t.Run("bad format", func(t *testing.T) {
		cfg := *spiffeCfg
		cfg.BootstrapBundlePath = "/etc/spire/domain1.pem"
		cfg.BootstrapBundleFormat = "der"
		require.EqualError(t, validateFederatesWithBootstrap(td, &cfg),
			`bootstrap_bundle_format must be "pem" or "spiffe"`)
	})
}

func httpsSPIFFEConfigTest(t *testing.T) federatesWithConfig {
	configString := `bundle_endpoint_url = "https://192.168.1.1:1337"
	bundle_endpoint_profile "https_spiffe" {
		endpoint_spiffe_id = "spiffe://domain1.test/bundle/endpoint"
	}`
	httpsSPIFFEConfig := new(federatesWithConfig)
	require.NoError(t, hcl.Decode(httpsSPIFFEConfig, configString))

	return *httpsSPIFFEConfig
}

func webPKIConfigTest(t *testing.T) federatesWithConfig {
	configString := `bundle_endpoint_url = "https://192.168.1.1:1337"
		bundle_endpoint_profile "https_web" {}`
	webPKIConfig := new(federatesWithConfig)
	require.NoError(t, hcl.Decode(webPKIConfig, configString))

	return *webPKIConfig
}
