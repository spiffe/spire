package catalog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"time"

	"github.com/andres-erbsen/clock"
	"github.com/sirupsen/logrus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	metricsv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/hostservice/common/metrics/v1"
	agentstorev1 "github.com/spiffe/spire-plugin-sdk/proto/spire/hostservice/server/agentstore/v1"
	identityproviderv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/hostservice/server/identityprovider/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/common/health"
	"github.com/spiffe/spire/pkg/common/hostservice/metricsservice"
	"github.com/spiffe/spire/pkg/common/telemetry"
	ds_telemetry "github.com/spiffe/spire/pkg/common/telemetry/server/datastore"
	km_telemetry "github.com/spiffe/spire/pkg/common/telemetry/server/keymanager"
	"github.com/spiffe/spire/pkg/server/cache/dscache"
	"github.com/spiffe/spire/pkg/server/datastore"
	ds_sql "github.com/spiffe/spire/pkg/server/datastore/sqlstore"
	ds_sql_v2 "github.com/spiffe/spire/pkg/server/datastore/sqlstorev2"
	"github.com/spiffe/spire/pkg/server/hostservice/agentstore"
	"github.com/spiffe/spire/pkg/server/hostservice/identityprovider"
	"github.com/spiffe/spire/pkg/server/plugin/bundlepublisher"
	"github.com/spiffe/spire/pkg/server/plugin/credentialcomposer"
	"github.com/spiffe/spire/pkg/server/plugin/keymanager"
	"github.com/spiffe/spire/pkg/server/plugin/nodeattestor"
	"github.com/spiffe/spire/pkg/server/plugin/nodeattestor/jointoken"
	"github.com/spiffe/spire/pkg/server/plugin/notifier"
	"github.com/spiffe/spire/pkg/server/plugin/upstreamauthority"
)

const (
	bundlePublisherType    = "BundlePublisher"
	credentialComposerType = "CredentialComposer" //nolint: gosec // this is not a hardcoded credential...
	dataStoreType          = "DataStore"
	keyManagerType         = "KeyManager"
	nodeAttestorType       = "NodeAttestor"
	notifierType           = "Notifier"
	upstreamAuthorityType  = "UpstreamAuthority"
)

// Default amount of time events live before they are pruned
const defaultPruneEventsOlderThan = 12 * time.Hour

var ReconfigureTask = catalog.ReconfigureTask

var errDataStorePluggability = fmt.Errorf("pluggability for the DataStore is deprecated; only the built-in %q and %q plugins are supported", ds_sql.PluginName, ds_sql_v2.PluginName)

type Catalog interface {
	GetBundlePublishers() []bundlepublisher.BundlePublisher
	GetCredentialComposers() []credentialcomposer.CredentialComposer
	GetDataStore() datastore.DataStore
	GetNodeAttestorNamed(name string) (nodeattestor.NodeAttestor, bool)
	GetKeyManager() keymanager.KeyManager
	GetNotifiers() []notifier.Notifier
	GetUpstreamAuthority() (upstreamauthority.UpstreamAuthority, bool)
}

type PluginConfigs = catalog.PluginConfigs

type Config struct {
	Log           logrus.FieldLogger
	TrustDomain   spiffeid.TrustDomain
	PluginConfigs PluginConfigs

	Metrics          telemetry.Metrics
	IdentityProvider *identityprovider.IdentityProvider
	AgentStore       *agentstore.AgentStore
	HealthChecker    health.Checker

	// PruneEventsOlderThan controls how long events can live before they are pruned
	PruneEventsOlderThan time.Duration

	// EventTimeout controls how long to wait for an event before giving up
	EventTimeout time.Duration
}

type datastoreRepository struct{ datastore.Repository }

type Repository struct {
	bundlePublisherRepository
	credentialComposerRepository
	datastoreRepository
	keyManagerRepository
	nodeAttestorRepository
	notifierRepository
	upstreamAuthorityRepository

	log      logrus.FieldLogger
	dsCloser io.Closer
	catalog  *catalog.Catalog
}

// sqlDataStorePlugin is a built-in SQL datastore: "sql" or "sql_v2".
type sqlDataStorePlugin interface {
	datastore.DataStore
	io.Closer
	ConfigureFormat(ctx context.Context, configuration string, format catalog.ConfigFormat) error
	Validate(ctx context.Context, coreConfig catalog.CoreConfig, configuration string, format catalog.ConfigFormat) (*configv1.ValidateResponse, error)
	SetPruneEventsOlderThan(olderThan time.Duration)
	SetEventTimeout(eventTimeout time.Duration)
}

type dsConfigurer struct {
	ds sqlDataStorePlugin
}

func (c *dsConfigurer) Configure(ctx context.Context, _ catalog.CoreConfig, configuration string, format catalog.ConfigFormat) error {
	return c.ds.ConfigureFormat(ctx, configuration, format)
}

func (c *dsConfigurer) Validate(ctx context.Context, coreConfig catalog.CoreConfig, configuration string, format catalog.ConfigFormat) (*configv1.ValidateResponse, error) {
	return c.ds.Validate(ctx, coreConfig, configuration, format)
}

func (repo *Repository) Plugins() map[string]catalog.PluginRepo {
	return map[string]catalog.PluginRepo{
		bundlePublisherType:    &repo.bundlePublisherRepository,
		credentialComposerType: &repo.credentialComposerRepository,
		keyManagerType:         &repo.keyManagerRepository,
		nodeAttestorType:       &repo.nodeAttestorRepository,
		notifierType:           &repo.notifierRepository,
		upstreamAuthorityType:  &repo.upstreamAuthorityRepository,
	}
}

func (repo *Repository) Services() []catalog.ServiceRepo {
	return nil
}

func (repo *Repository) Reconfigure(ctx context.Context) {
	repo.catalog.Reconfigure(ctx)
}

func (repo *Repository) Close() {
	// Must close in reverse initialization order!

	if repo.catalog != nil {
		repo.log.Debug("Closing catalog")
		if err := repo.catalog.Close(); err == nil {
			repo.log.Info("Catalog closed")
		} else {
			repo.log.WithError(err).Error("Failed to close catalog")
		}
	}

	if repo.dsCloser != nil {
		repo.log.Debug("Closing DataStore")
		if err := repo.dsCloser.Close(); err == nil {
			repo.log.Info("DataStore closed")
		} else {
			repo.log.WithError(err).Error("Failed to close DataStore")
		}
	}
}

func Load(ctx context.Context, config Config) (_ *Repository, err error) {
	if c, ok := config.PluginConfigs.Find(nodeAttestorType, jointoken.PluginName); ok && c.IsEnabled() && c.IsExternal() {
		return nil, errors.New("the built-in join_token node attestor cannot be overridden by an external plugin")
	}

	repo := &Repository{
		log: config.Log,
	}
	defer func() {
		if err != nil {
			repo.Close()
		}
	}()

	coreConfig := catalog.CoreConfig{
		TrustDomain: config.TrustDomain,
	}

	// Strip out the Datastore plugin configuration and load the SQL plugin
	// directly. This allows us to bypass gRPC and get rid of response limits.
	dataStoreConfigs, pluginConfigs := config.PluginConfigs.FilterByType(dataStoreType)
	sqlDataStore, err := loadSQLDataStore(ctx, config, coreConfig, dataStoreConfigs)
	if err != nil {
		return nil, err
	}
	repo.dsCloser = sqlDataStore

	repo.catalog, err = catalog.Load(ctx, catalog.Config{
		Log:           config.Log,
		CoreConfig:    coreConfig,
		PluginConfigs: pluginConfigs,
		HostServices: []pluginsdk.ServiceServer{
			identityproviderv1.IdentityProviderServiceServer(config.IdentityProvider.V1()),
			agentstorev1.AgentStoreServiceServer(config.AgentStore.V1()),
			metricsv1.MetricsServiceServer(metricsservice.V1(config.Metrics)),
		},
	}, repo)
	if err != nil {
		return nil, err
	}

	var dataStore datastore.DataStore = sqlDataStore
	_ = config.HealthChecker.AddCheck("catalog.datastore", &datastore.Health{
		DataStore: dataStore,
	})

	dataStore = ds_telemetry.WithMetrics(dataStore, config.Metrics)
	dataStore = dscache.New(dataStore, clock.New())

	repo.SetDataStore(dataStore)
	repo.SetKeyManager(km_telemetry.WithMetrics(repo.GetKeyManager(), config.Metrics))

	return repo, nil
}

func ValidateConfig(ctx context.Context, config Config) (pluginNotes map[string][]string, valid bool, err error) {
	if c, ok := config.PluginConfigs.Find(nodeAttestorType, jointoken.PluginName); ok && c.IsEnabled() && c.IsExternal() {
		return nil, false, errors.New("the built-in join_token node attestor cannot be overridden by an external plugin")
	}

	repo := &Repository{
		log: config.Log,
	}
	defer func() {
		repo.Close()
	}()

	coreConfig := catalog.CoreConfig{
		TrustDomain: config.TrustDomain,
	}

	pluginNotes = make(map[string][]string)
	dataStoreConfigs, pluginConfigs := config.PluginConfigs.FilterByType(dataStoreType)
	dsName := ds_sql.PluginName
	if len(dataStoreConfigs) != 0 {
		dsName = dataStoreConfigs[0].Name
	}
	datastorePluginId := fmt.Sprintf("%s \"%s\"", dataStoreType, dsName)
	dsNotes, dsValid := validateDataStore(ctx, config, coreConfig, dataStoreConfigs, repo)
	if len(dsNotes) != 0 {
		pluginNotes[datastorePluginId] = dsNotes
	}

	validateResp, pluginsValid, err := catalog.ValidatePluginConfigs(ctx, catalog.Config{
		Log:           config.Log,
		CoreConfig:    coreConfig,
		PluginConfigs: pluginConfigs,
		HostServices: []pluginsdk.ServiceServer{
			identityproviderv1.IdentityProviderServiceServer(config.IdentityProvider.V1()),
			agentstorev1.AgentStoreServiceServer(config.AgentStore.V1()),
			metricsv1.MetricsServiceServer(metricsservice.V1(config.Metrics)),
		},
	}, repo)

	if validateResp != nil {
		maps.Copy(pluginNotes, validateResp)
	}

	return pluginNotes, dsValid && pluginsValid, err
}

// validateDataStore returns the notes for the DataStore configuration and
// whether the configuration is valid. Notes can be informational, so they do
// not by themselves make the configuration invalid.
func validateDataStore(ctx context.Context, config Config, coreConfig catalog.CoreConfig, dataStoreConfigs catalog.PluginConfigs, repo *Repository) ([]string, bool) {
	switch {
	case len(dataStoreConfigs) == 0:
		return []string{"'datastore' must be configured"}, false
	case len(dataStoreConfigs) > 1:
		return []string{"only one DataStore plugin is allowed"}, false
	}
	dsConfig := dataStoreConfigs[0]
	if dsConfig.IsExternal() {
		return []string{errDataStorePluggability.Error()}, false
	}
	ds, err := newSQLDataStore(dsConfig.Name, config.Log)
	if err != nil {
		return []string{err.Error()}, false
	}
	repo.dsCloser = ds

	dsConfigString, dsConfigFormat, err := catalog.GetPluginConfigString(dsConfig)
	if err != nil {
		return []string{fmt.Sprintf("failed to read plugin configuration: %s", err)}, false
	}
	resp, err := ds.Validate(ctx, coreConfig, dsConfigString, dsConfigFormat)
	switch {
	case resp != nil && len(resp.Notes) != 0:
		return resp.Notes, err == nil && resp.Valid
	case err != nil:
		return []string{err.Error()}, false
	case resp != nil:
		return nil, resp.Valid
	}
	return nil, true
}

func loadSQLDataStore(ctx context.Context, config Config, coreConfig catalog.CoreConfig, datastoreConfigs catalog.PluginConfigs) (sqlDataStorePlugin, error) {
	switch {
	case len(datastoreConfigs) == 0:
		return nil, errors.New("expecting a DataStore plugin")
	case len(datastoreConfigs) > 1:
		return nil, errors.New("only one DataStore plugin is allowed")
	}

	sqlConfig := datastoreConfigs[0]

	if sqlConfig.IsExternal() {
		return nil, errDataStorePluggability
	}
	if sqlConfig.DataSource == nil {
		sqlConfig.DataSource = catalog.FixedData{Data: "", Format: catalog.ConfigFormatHCL}
	}

	dsLog := config.Log.WithField(telemetry.SubsystemName, sqlConfig.Name)
	ds, err := newSQLDataStore(sqlConfig.Name, dsLog)
	if err != nil {
		return nil, err
	}
	if sqlConfig.Name == ds_sql_v2.PluginName {
		config.Log.Warn(`DataStore "sql_v2" is experimental. Please see doc/upgrading.md for upgrade and compatibility considerations for experimental features.`)
	}
	pruneEventsOlderThan := config.PruneEventsOlderThan
	if pruneEventsOlderThan == 0 {
		pruneEventsOlderThan = defaultPruneEventsOlderThan
	}
	ds.SetPruneEventsOlderThan(pruneEventsOlderThan)
	if config.EventTimeout != 0 {
		ds.SetEventTimeout(config.EventTimeout)
	}
	dsConf := &dsConfigurer{ds: ds}
	if _, err := catalog.ConfigurePlugin(ctx, coreConfig, dsConf, sqlConfig.DataSource, ""); err != nil {
		return nil, err
	}

	if sqlConfig.DataSource.IsDynamic() {
		config.Log.Warn("DataStore is not reconfigurable even with a dynamic data source")
	}

	config.Log.WithField(telemetry.Reconfigurable, false).Info("Configured DataStore")
	return ds, nil
}

func newSQLDataStore(name string, log logrus.FieldLogger) (sqlDataStorePlugin, error) {
	switch name {
	case ds_sql.PluginName:
		return ds_sql.New(log), nil
	case ds_sql_v2.PluginName:
		return ds_sql_v2.New(log), nil
	default:
		return nil, errDataStorePluggability
	}
}
