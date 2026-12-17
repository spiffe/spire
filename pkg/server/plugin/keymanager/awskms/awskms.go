package awskms

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andres-erbsen/clock"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	rgtatypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	"github.com/gofrs/uuid/v5"
	"github.com/hashicorp/go-hclog"
	keymanagerv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/keymanager/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/common/cryptoutil"
	"github.com/spiffe/spire/pkg/common/diskutil"
	"github.com/spiffe/spire/pkg/common/pluginconf"
	"github.com/spiffe/spire/pkg/common/plugindecode"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	pluginName  = "aws_kms"
	aliasPrefix = "alias/SPIRE_SERVER/"

	// Logging tags
	keyArnTag    = "key_arn"
	aliasNameTag = "alias_name"
	reasonTag    = "reason"
	replicaTag   = "replica_region"

	replicaPollInterval    = time.Second
	replicaCreatingTimeout = time.Minute

	// KMS resource tags for key discovery
	tagKeyServerTD   = "spire-server-td"   // Trust domain (no hashing needed - AWS allows dots and long values)
	tagKeyServerID   = "spire-server-id"   // Server identifier
	tagKeyLastUpdate = "spire-last-update" // Unix timestamp of last update
	tagKeyActive     = "spire-active"      // "true" if key is actively managed
	tagKeySPIREKeyID = "spire-key-id"      // SPIRE key identifier

	// Alias-based discovery task frequencies (legacy; will be deprecated in a future version and removed in a later one)
	refreshAliasesFrequency = time.Hour * 6
	disposeAliasesFrequency = time.Hour * 24
	aliasThreshold          = time.Hour * 24 * 14 // two weeks
	disposeKeysFrequency    = time.Hour * 48
	keyThreshold            = time.Hour * 48 // 48 hours for orphaned keys without aliases

	// Tag-based discovery task frequencies
	keepActiveKeysFrequency     = time.Hour * 6
	disposeKeysViaTagsFrequency = time.Hour * 48
	keyThresholdForTagDiscovery = time.Hour * 24 * 14 // two weeks for tagged keys

	keyDeletionPendingWindowDays = 7
	unusedKeyDeletionTimeout     = 30 * time.Second
)

var (
	errReplicaCreating   = errors.New("replica key is still being created")
	validTagKeyPattern   = regexp.MustCompile(`^[\p{L}\p{N}\s+\-=._:/@]+$`)
	validTagValuePattern = regexp.MustCompile(`^[\p{L}\p{N}\s+\-=._:/@]*$`)
)

func BuiltIn() catalog.BuiltIn {
	return builtin(New())
}

func builtin(p *Plugin) catalog.BuiltIn {
	return catalog.MakeBuiltIn(pluginName,
		keymanagerv1.KeyManagerPluginServer(p),
		configv1.ConfigServiceServer(p),
	)
}

type keyEntry struct {
	Arn                string
	AliasName          string
	PublicKey          *keymanagerv1.PublicKey
	MultiRegion        bool
	MultiRegionKeyType types.MultiRegionKeyType

	// mldsaPublicKey is the parsed ML-DSA public key, only set for ML-DSA
	// keys. It is used to compute the external μ when signing.
	mldsaPublicKey *mldsa.PublicKey
}

type pluginHooks struct {
	newKMSClient     func(aws.Config) (kmsClient, error)
	newTaggingClient func(aws.Config) (taggingClient, error)
	newSTSClient     func(aws.Config) (stsClient, error)
	clk              clock.Clock
	// just for testing
	scheduleDeleteSignal chan error
	refreshAliasesSignal chan error
	disposeAliasesSignal chan error
	disposeKeysSignal    chan error
	keepActiveKeysSignal chan error
	replicateSignal      chan error
}

// Plugin is the main representation of this keymanager plugin
type Plugin struct {
	keymanagerv1.UnsafeKeyManagerServer
	configv1.UnsafeConfigServer

	log            hclog.Logger
	mu             sync.RWMutex
	entries        map[string]keyEntry
	kmsClient      kmsClient
	taggingClient  taggingClient
	stsClient      stsClient
	trustDomain    string
	serverID       string
	scheduleDelete chan string
	cancelTasks    context.CancelFunc
	hooks          pluginHooks
	keyPolicy      *string
	keyTags        []types.Tag

	// useTagBasedDiscovery indicates whether to use tag-based or alias-based key discovery
	useTagBasedDiscovery bool

	// replicate carries keys awaiting replication, one queue per replica
	// region. Queues are kept separate so that an unreachable region only
	// delays its own replication rather than every region's.
	replicate map[string]*replicationQueue
}

// replicateRequest holds the desired replica state, including metadata that
// AWS does not copy from the primary.
type replicateRequest struct {
	spireKeyID        string
	keyArn            string
	aliasName         string
	description       string
	policy            *string
	supersededKeyArns []string
	creatingSince     time.Time
}

// Config provides configuration context for the plugin
type Config struct {
	AccessKeyID        string            `hcl:"access_key_id" json:"access_key_id" yaml:"access_key_id"`
	SecretAccessKey    string            `hcl:"secret_access_key" json:"secret_access_key" yaml:"secret_access_key"`
	Region             string            `hcl:"region" json:"region" yaml:"region"`
	KeyIdentifierFile  string            `hcl:"key_identifier_file" json:"key_identifier_file" yaml:"key_identifier_file"`
	KeyIdentifierValue string            `hcl:"key_identifier_value" json:"key_identifier_value" yaml:"key_identifier_value"`
	KeyPolicyFile      string            `hcl:"key_policy_file" json:"key_policy_file" yaml:"key_policy_file"`
	KeyTags            map[string]string `hcl:"key_tags" json:"key_tags" yaml:"key_tags"`

	// EnableTagBasedKeyDiscovery enables the use of AWS Resource Groups Tagging API
	// for efficient key discovery instead of the legacy alias-based approach.
	// When enabled, keys are discovered using SPIRE-specific tags (spire-server-td,
	// spire-server-id, spire-active).
	// This eliminates the need for broad ListKeys + DescribeKey permissions and reduces API costs.
	//
	// Default: false (uses legacy alias-based discovery)
	// In a future SPIRE version, this will default to true. The alias-based
	// approach will be deprecated in a future version and removed in a later one.
	//
	// Note: When enabled, the plugin requires the tag:GetResources IAM
	// permission (from the AWS Resource Groups Tagging API).
	EnableTagBasedKeyDiscovery bool `hcl:"enable_tag_based_key_discovery" json:"enable_tag_based_key_discovery" yaml:"enable_tag_based_key_discovery"`

	ReplicaRegions []string `hcl:"replica_regions" json:"replica_regions" yaml:"replica_regions"`
}

func buildConfig(coreConfig catalog.CoreConfig, text string, format catalog.ConfigFormat, status *pluginconf.Status) *Config {
	newConfig := new(Config)
	if err := plugindecode.DecodeConfig(text, format, newConfig); err != nil {
		status.ReportErrorf("unable to decode configuration: %v", err)
		return nil
	}

	if newConfig.Region == "" {
		status.ReportError("configuration is missing a region")
	}

	if newConfig.KeyIdentifierValue != "" {
		re := regexp.MustCompile(".*[^A-z0-9/_-].*")
		if re.MatchString(newConfig.KeyIdentifierValue) {
			status.ReportError("Key identifier must contain only alphanumeric characters, forward slashes (/), underscores (_), and dashes (-)")
		}
		if strings.HasPrefix(newConfig.KeyIdentifierValue, "alias/aws/") {
			status.ReportError("Key identifier must not start with alias/aws/")
		}
		if len(newConfig.KeyIdentifierValue) > 256 {
			status.ReportError("Key identifier must not be longer than 256 characters")
		}
	}

	if newConfig.KeyIdentifierFile == "" && newConfig.KeyIdentifierValue == "" {
		status.ReportError("configuration requires a key identifier file or a key identifier value")
	}

	if newConfig.KeyIdentifierFile != "" && newConfig.KeyIdentifierValue != "" {
		status.ReportError("configuration can't have a key identifier file and a key identifier value at the same time")
	}

	seenReplicaRegions := make(map[string]struct{}, len(newConfig.ReplicaRegions))
	for _, region := range newConfig.ReplicaRegions {
		switch region {
		case "":
			status.ReportError("replica_regions must not contain an empty region")
		case newConfig.Region:
			status.ReportErrorf("replica region %q must be different from the configured region", region)
		default:
			if _, ok := seenReplicaRegions[region]; ok {
				status.ReportErrorf("replica region %q is duplicated", region)
			}
			seenReplicaRegions[region] = struct{}{}
		}
	}

	if len(newConfig.KeyTags) > 0 {
		if err := validateTags(newConfig.KeyTags); err != nil {
			status.ReportErrorf("invalid configuration for key tags: %v", err)
		}
	}

	return newConfig
}

// New returns an instantiated plugin
func New() *Plugin {
	return newPlugin(newKMSClient, newTaggingClient, newSTSClient)
}

func newPlugin(
	newKMSClient func(aws.Config) (kmsClient, error),
	newTaggingClient func(aws.Config) (taggingClient, error),
	newSTSClient func(aws.Config) (stsClient, error),
) *Plugin {
	return &Plugin{
		entries: make(map[string]keyEntry),
		hooks: pluginHooks{
			newKMSClient:     newKMSClient,
			newTaggingClient: newTaggingClient,
			newSTSClient:     newSTSClient,
			clk:              clock.New(),
		},
		scheduleDelete: make(chan string, 120),
	}
}

// SetLogger sets a logger
func (p *Plugin) SetLogger(log hclog.Logger) {
	p.log = log
}

// Configure sets up the plugin
func (p *Plugin) Configure(ctx context.Context, req *configv1.ConfigureRequest) (*configv1.ConfigureResponse, error) {
	newConfig, _, err := pluginconf.Build(req, buildConfig)
	if err != nil {
		return nil, err
	}

	var keyPolicy *string
	if newConfig.KeyPolicyFile != "" {
		policyBytes, err := os.ReadFile(newConfig.KeyPolicyFile)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "failed to read file configured in 'key_policy_file': %v", err)
		}
		policyStr := string(policyBytes)
		keyPolicy = &policyStr
	}

	serverID := newConfig.KeyIdentifierValue
	if serverID == "" {
		serverID, err = getOrCreateServerID(newConfig.KeyIdentifierFile)
		if err != nil {
			return nil, err
		}
	}
	p.log.Debug("Loaded server id", "server_id", serverID)

	awsCfg, err := newAWSConfig(ctx, newConfig, newConfig.Region)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to create client configuration: %v", err)
	}

	sc, err := p.hooks.newSTSClient(awsCfg)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to create STS client: %v", err)
	}

	kc, err := p.hooks.newKMSClient(awsCfg)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to create KMS client: %v", err)
	}

	// A client per replica region. Aliases are region-local resources, so the
	// plugin needs to reach each replica region directly to make the replica
	// discoverable there and to clean it up on rotation.
	replicaClients := make(map[string]kmsClient, len(newConfig.ReplicaRegions))
	replicateQueues := make(map[string]*replicationQueue, len(newConfig.ReplicaRegions))
	for _, region := range newConfig.ReplicaRegions {
		replicaCfg, err := newAWSConfig(ctx, newConfig, region)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "failed to load AWS config for replica region %q: %v", region, err)
		}
		rc, err := p.hooks.newKMSClient(replicaCfg)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "failed to create KMS client for replica region %q: %v", region, err)
		}
		replicaClients[region] = rc
		replicateQueues[region] = newReplicationQueue()
	}

	// Determine which discovery mode to use
	useTagBasedDiscovery := newConfig.EnableTagBasedKeyDiscovery

	if useTagBasedDiscovery {
		p.log.Info("Tag-based key discovery enabled")
	} else {
		p.log.Warn("Alias-based key discovery will be deprecated in a future version and removed in a later one. " +
			"Enable 'enable_tag_based_key_discovery' to switch to tag-based discovery, which efficiently " +
			"finds only the keys managed by this plugin instance.")
	}

	// Initialize the appropriate fetcher based on configuration
	var keyEntries []*keyEntry
	var spireTags []types.Tag
	if useTagBasedDiscovery {
		// Build SPIRE-specific tags so they can be used during migration
		// and applied to newly created keys.
		spireTags = p.buildSPIRETags(serverID, req.CoreConfiguration.TrustDomain)
		// Create tagging client for tag-based discovery
		tc, err := p.hooks.newTaggingClient(awsCfg)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "failed to create tagging client: %v", err)
		}

		fetcher := &keyFetcher{
			log:           p.log,
			kmsClient:     kc,
			taggingClient: tc,
			serverID:      serverID,
			trustDomain:   req.CoreConfiguration.TrustDomain,
		}
		p.log.Debug("Fetching keys using tag-based discovery from AWS Resource Groups Tagging API")
		lastUpdate := strconv.FormatInt(p.hooks.clk.Now().Unix(), 10)
		keyEntries, err = fetcher.fetchKeyEntriesWithMigration(ctx, spireTags, lastUpdate)
		if err != nil {
			return nil, err
		}
		p.taggingClient = tc
	} else {
		// Use legacy alias-based discovery
		fetcher := &keyFetcher{
			log:         p.log,
			kmsClient:   kc,
			serverID:    serverID,
			trustDomain: req.CoreConfiguration.TrustDomain,
		}
		p.log.Debug("Fetching keys using legacy alias-based discovery from KMS")
		keyEntries, err = fetcher.fetchKeyEntriesViaAlias(ctx)
		if err != nil {
			return nil, err
		}
	}

	if keyPolicy == nil && len(newConfig.ReplicaRegions) > 0 {
		for _, entry := range keyEntries {
			if entry.MultiRegion && entry.MultiRegionKeyType == types.MultiRegionKeyTypePrimary {
				keyPolicy, err = p.createDefaultPolicy(ctx, sc)
				if err != nil {
					return nil, status.Errorf(codes.Internal, "unable to create policy: %v", err)
				}
				break
			}
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	p.setCache(keyEntries)
	p.kmsClient = kc
	p.stsClient = sc
	p.trustDomain = req.CoreConfiguration.TrustDomain
	p.serverID = serverID
	p.useTagBasedDiscovery = useTagBasedDiscovery
	p.replicate = replicateQueues
	p.keyPolicy = keyPolicy

	// Build the tag list applied to every new key. SPIRE-specific tags are
	// only included when tag-based discovery is enabled, so that the legacy
	// alias-based path does not require the kms:TagResource permission.
	switch {
	case useTagBasedDiscovery && len(newConfig.KeyTags) > 0:
		userTags := buildKeyTags(newConfig.KeyTags)
		// Build a fresh slice to avoid mutating the spireTags backing array.
		p.keyTags = make([]types.Tag, 0, len(spireTags)+len(userTags))
		p.keyTags = append(p.keyTags, spireTags...)
		p.keyTags = append(p.keyTags, userTags...)
	case useTagBasedDiscovery:
		p.keyTags = spireTags
	case len(newConfig.KeyTags) > 0:
		p.keyTags = buildKeyTags(newConfig.KeyTags)
	default:
		p.keyTags = nil
	}

	for spireKeyID, entry := range p.entries {
		p.enqueueReplication(spireKeyID, &entry, "")
	}

	// cancels previous tasks in case of re-configure
	if p.cancelTasks != nil {
		p.cancelTasks()
	}

	// Start background tasks based on discovery mode
	ctx, p.cancelTasks = context.WithCancel(context.Background())
	go p.scheduleDeleteTask(ctx)
	for region, replicaClient := range replicaClients {
		go p.replicateTask(ctx, region, kc, replicaClient, replicateQueues[region])
	}

	// Always refresh aliases so a downgrade to a version without
	// tag-based discovery still finds keys with fresh aliases.
	go p.refreshAliasesTask(ctx)

	if useTagBasedDiscovery {
		go p.keepActiveKeysTask(ctx)
		go p.disposeKeysViaTagsTask(ctx)
	} else {
		go p.disposeAliasesTask(ctx)
		go p.disposeKeysTask(ctx)
	}

	return &configv1.ConfigureResponse{}, nil
}

func (p *Plugin) Validate(ctx context.Context, req *configv1.ValidateRequest) (*configv1.ValidateResponse, error) {
	_, notes, err := pluginconf.Build(req, buildConfig)

	return &configv1.ValidateResponse{
		Valid: err == nil,
		Notes: notes,
	}, nil
}

// GenerateKey creates a key in KMS. If a key already exists in the local storage, it is updated.
func (p *Plugin) GenerateKey(ctx context.Context, req *keymanagerv1.GenerateKeyRequest) (*keymanagerv1.GenerateKeyResponse, error) {
	if req.KeyId == "" {
		return nil, status.Error(codes.InvalidArgument, "key id is required")
	}
	if req.KeyType == keymanagerv1.KeyType_UNSPECIFIED_KEY_TYPE {
		return nil, status.Error(codes.InvalidArgument, "key type is required")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	spireKeyID := req.KeyId
	supersededEntry, hasSuperseded := p.entries[spireKeyID]

	newKeyEntry, err := p.createKey(ctx, spireKeyID, req.KeyType)
	if err != nil {
		return nil, err
	}

	err = p.assignAlias(ctx, newKeyEntry)
	if err != nil {
		if p.aliasCallMissedKey(ctx, newKeyEntry, err) {
			p.deleteUnusedKey(ctx, newKeyEntry.Arn)
		}
		return nil, status.Error(codes.Internal, err.Error())
	}

	p.entries[spireKeyID] = *newKeyEntry

	var supersededKeyArn string
	if hasSuperseded {
		supersededKeyArn = supersededEntry.Arn
	}
	p.enqueueReplication(spireKeyID, newKeyEntry, supersededKeyArn)

	return &keymanagerv1.GenerateKeyResponse{
		PublicKey: newKeyEntry.PublicKey,
	}, nil
}

// SignData creates a digital signature for the data to be signed
func (p *Plugin) SignData(ctx context.Context, req *keymanagerv1.SignDataRequest) (*keymanagerv1.SignDataResponse, error) {
	if req.KeyId == "" {
		return nil, status.Error(codes.InvalidArgument, "key id is required")
	}
	if req.SignerOpts == nil {
		return nil, status.Error(codes.InvalidArgument, "signer opts is required")
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	keyEntry, hasKey := p.entries[req.KeyId]
	if !hasKey {
		return nil, status.Errorf(codes.NotFound, "key %q not found", req.KeyId)
	}

	signingAlgo, err := signingAlgorithmForKMS(keyEntry.PublicKey.Type, req.SignerOpts)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	message := req.Data
	messageType := types.MessageTypeDigest
	if isMLDSA(keyEntry.PublicKey.Type) {
		// ML-DSA signs the full message. Rather than sending it as RAW, which
		// KMS limits to 4096 bytes, compute the message representative
		// locally so messages of any size can be signed.
		message = cryptoutil.MLDSAExternalMu(keyEntry.mldsaPublicKey, req.Data)
		messageType = types.MessageTypeExternalMu
	}

	signResp, err := p.kmsClient.Sign(ctx, &kms.SignInput{
		KeyId:            &keyEntry.Arn,
		Message:          message,
		MessageType:      messageType,
		SigningAlgorithm: signingAlgo,
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to sign: %v", err)
	}

	return &keymanagerv1.SignDataResponse{
		Signature:      signResp.Signature,
		KeyFingerprint: keyEntry.PublicKey.Fingerprint,
	}, nil
}

// GetPublicKey returns the public key for a given key
func (p *Plugin) GetPublicKey(_ context.Context, req *keymanagerv1.GetPublicKeyRequest) (*keymanagerv1.GetPublicKeyResponse, error) {
	if req.KeyId == "" {
		return nil, status.Error(codes.InvalidArgument, "key id is required")
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	entry, ok := p.entries[req.KeyId]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "key %q not found", req.KeyId)
	}

	return &keymanagerv1.GetPublicKeyResponse{
		PublicKey: entry.PublicKey,
	}, nil
}

// GetPublicKeys return the publicKey for all the keys
func (p *Plugin) GetPublicKeys(context.Context, *keymanagerv1.GetPublicKeysRequest) (*keymanagerv1.GetPublicKeysResponse, error) {
	var keys []*keymanagerv1.PublicKey
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, key := range p.entries {
		keys = append(keys, key.PublicKey)
	}

	return &keymanagerv1.GetPublicKeysResponse{PublicKeys: keys}, nil
}

// tagsForKey returns the tags applied to a key belonging to the given SPIRE
// key ID. Replicas are tagged with the same set, so this must stay the single
// source of truth: a replica missing spire-key-id satisfies the tag-based
// discovery filter but cannot be mapped back to a SPIRE key, and is silently
// discarded in the replica region. The caller must hold p.mu.
func (p *Plugin) tagsForKey(spireKeyID string) []types.Tag {
	if !p.useTagBasedDiscovery {
		// Legacy alias-based mode: only apply user-defined tags (if any).
		if len(p.keyTags) == 0 {
			return nil
		}
		return append([]types.Tag(nil), p.keyTags...)
	}

	// When tag-based discovery is enabled, append the per-key SPIRE key ID tag
	// so the key can be looked up by ID via the tagging API, and stamp
	// spire-last-update so the key is immediately eligible for staleness
	// evaluation. Stamping at creation (rather than waiting for the first
	// keepActiveKeys tick) ensures a key is never left with spire-active=true
	// but no spire-last-update, which would make it undisposable by other
	// servers if this server dies before that tick.
	tags := make([]types.Tag, len(p.keyTags), len(p.keyTags)+2)
	copy(tags, p.keyTags)
	return append(tags,
		types.Tag{
			TagKey:   aws.String(tagKeySPIREKeyID),
			TagValue: aws.String(spireKeyID),
		},
		types.Tag{
			TagKey:   aws.String(tagKeyLastUpdate),
			TagValue: aws.String(strconv.FormatInt(p.hooks.clk.Now().Unix(), 10)),
		},
	)
}

func (p *Plugin) createKey(ctx context.Context, spireKeyID string, keyType keymanagerv1.KeyType) (*keyEntry, error) {
	description := p.descriptionFromSpireKeyID(spireKeyID)
	keySpec, ok := keySpecFromKeyType(keyType)
	if !ok {
		return nil, status.Errorf(codes.Internal, "unsupported key type: %v", keyType)
	}

	if p.keyPolicy == nil {
		defaultPolicy, err := p.createDefaultPolicy(ctx, p.stsClient)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "unable to create policy: %v", err)
		}
		p.keyPolicy = defaultPolicy
	}

	multiRegion := len(p.replicate) > 0
	createKeyInput := &kms.CreateKeyInput{
		Description: aws.String(description),
		KeyUsage:    types.KeyUsageTypeSignVerify,
		KeySpec:     keySpec,
		Policy:      p.keyPolicy,
		MultiRegion: aws.Bool(multiRegion),
	}

	createKeyInput.Tags = p.tagsForKey(spireKeyID)

	key, err := p.kmsClient.CreateKey(ctx, createKeyInput)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to create key: %v", err)
	}
	if key == nil || key.KeyMetadata == nil || key.KeyMetadata.Arn == nil {
		return nil, status.Error(codes.Internal, "malformed create key response")
	}
	p.log.Debug("Key created", keyArnTag, *key.KeyMetadata.Arn)

	pub, err := p.kmsClient.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: key.KeyMetadata.Arn})
	if err != nil {
		p.deleteUnusedKey(ctx, *key.KeyMetadata.Arn)
		return nil, status.Errorf(codes.Internal, "failed to get public key: %v", err)
	}
	if pub == nil || pub.KeyId == nil || len(pub.PublicKey) == 0 {
		p.deleteUnusedKey(ctx, *key.KeyMetadata.Arn)
		return nil, status.Error(codes.Internal, "malformed get public key response")
	}

	entry, err := newKeyEntry(*key.KeyMetadata.Arn, p.aliasFromSpireKeyID(spireKeyID), spireKeyID, keyType, pub.PublicKey)
	if err != nil {
		return nil, err
	}
	entry.MultiRegion = multiRegion
	if multiRegion {
		entry.MultiRegionKeyType = types.MultiRegionKeyTypePrimary
	}
	return entry, nil
}

func (p *Plugin) assignAlias(ctx context.Context, entry *keyEntry) error {
	oldEntry, hasOldEntry := p.entries[entry.PublicKey.Id]

	if !hasOldEntry {
		// create alias
		_, err := p.kmsClient.CreateAlias(ctx, &kms.CreateAliasInput{
			AliasName:   aws.String(entry.AliasName),
			TargetKeyId: &entry.Arn,
		})
		if err != nil {
			return fmt.Errorf("failed to create alias: %w", err)
		}
		p.log.Debug("Alias created", aliasNameTag, entry.AliasName, keyArnTag, entry.Arn)
	} else {
		// update alias
		_, err := p.kmsClient.UpdateAlias(ctx, &kms.UpdateAliasInput{
			AliasName:   aws.String(entry.AliasName),
			TargetKeyId: &entry.Arn,
		})
		if err != nil {
			return fmt.Errorf("failed to update alias: %w", err)
		}
		p.log.Debug("Alias updated", aliasNameTag, entry.AliasName, keyArnTag, entry.Arn)

		select {
		case p.scheduleDelete <- oldEntry.Arn:
			p.log.Debug("Key enqueued for deletion", keyArnTag, oldEntry.Arn)
		default:
			p.log.Error("Failed to enqueue key for deletion", keyArnTag, oldEntry.Arn)
		}
	}
	return nil
}

// aliasCallMissedKey reports whether a failed alias call certainly left the alias
// off the entry's key. A call can take effect even when its response is lost, and
// alias reads are eventually consistent, so any doubt keeps the key.
func (p *Plugin) aliasCallMissedKey(ctx context.Context, entry *keyEntry, aliasErr error) bool {
	var apiErr smithy.APIError
	if !errors.As(aliasErr, &apiErr) {
		return false
	}

	// KMS rejected the call, and the SDK does not retry these errors.
	switch apiErr.(type) {
	case *types.InvalidAliasNameException, *types.KMSInvalidStateException, *types.NotFoundException:
		return true
	case *types.AlreadyExistsException:
		return p.aliasTargetsOtherKey(ctx, entry)
	default:
		return apiErr.ErrorCode() == "AccessDeniedException"
	}
}

// aliasTargetsOtherKey reports whether the entry's alias points at a key other than the entry's key.
func (p *Plugin) aliasTargetsOtherKey(ctx context.Context, entry *keyEntry) bool {
	resp, err := p.kmsClient.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(entry.AliasName)})
	if err != nil || resp == nil || resp.KeyMetadata == nil || resp.KeyMetadata.Arn == nil {
		return false
	}
	return *resp.KeyMetadata.Arn != entry.Arn
}

// deleteUnusedKey schedules deletion of a key that was created but never put into use.
func (p *Plugin) deleteUnusedKey(ctx context.Context, keyArn string) {
	// The request may already be canceled, and the key is left behind if this call fails.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unusedKeyDeletionTimeout)
	defer cancel()

	_, err := p.kmsClient.ScheduleKeyDeletion(ctx, &kms.ScheduleKeyDeletionInput{
		KeyId:               aws.String(keyArn),
		PendingWindowInDays: aws.Int32(keyDeletionPendingWindowDays),
	})
	if err != nil {
		p.log.Warn("Failed to schedule deletion of unused key", keyArnTag, keyArn, reasonTag, err)
		return
	}
	p.log.Debug("Unused key scheduled for deletion", keyArnTag, keyArn)
}

func (p *Plugin) setCache(keyEntries []*keyEntry) {
	// clean previous cache
	p.entries = make(map[string]keyEntry)

	// add results to cache
	for _, e := range keyEntries {
		p.entries[e.PublicKey.Id] = *e
		p.log.Debug("Key loaded", keyArnTag, e.Arn, aliasNameTag, e.AliasName)
	}
}

// enqueueReplication never blocks the CA rotation path. The caller must hold
// p.mu.
func (p *Plugin) enqueueReplication(spireKeyID string, entry *keyEntry, supersededKeyArn string) {
	if len(p.replicate) == 0 || !entry.MultiRegion || entry.MultiRegionKeyType != types.MultiRegionKeyTypePrimary {
		return
	}

	req := replicateRequest{
		spireKeyID:  spireKeyID,
		keyArn:      entry.Arn,
		aliasName:   entry.AliasName,
		description: p.descriptionFromSpireKeyID(spireKeyID),
		policy:      p.keyPolicy,
	}
	if supersededKeyArn != "" {
		req.supersededKeyArns = []string{supersededKeyArn}
	}

	for _, queue := range p.replicate {
		queue.add(req)
	}
}

// isCurrentKey reports whether the given ARN is still the key the plugin holds
// for that SPIRE key ID.
func (p *Plugin) isCurrentKey(spireKeyID, keyArn string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	entry, ok := p.entries[spireKeyID]
	return ok && entry.Arn == keyArn
}

// replicateTask is a long-running task that replicates keys into a single
// replica region, and creates the alias that region needs to make the replica
// discoverable. There is one of these per region, so a region that is
// unreachable delays only its own replication and does not hold up the others.
func (p *Plugin) replicateTask(ctx context.Context, region string, primaryClient, replicaClient kmsClient, queue *replicationQueue) {
	const backoffMin, backoffMax = time.Second, time.Minute
	backoff := backoffMin
	refresh := p.hooks.clk.Ticker(refreshAliasesFrequency)
	defer refresh.Stop()

	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-refresh.C:
			p.refreshReplicaMetadata(ctx, region, replicaClient)
		case <-queue.ready:
			req := queue.pop()
			log := p.log.With(keyArnTag, req.keyArn, replicaTag, region)

			if !p.isCurrentKey(req.spireKeyID, req.keyArn) {
				log.Debug("Discarding replication of superseded key")
				p.notifyReplicate(nil)
				continue
			}

			keyID, ok := parseKeyIDFromArn(req.keyArn)
			if !ok {
				log.Error("Unable to determine key id for replication")
				p.notifyReplicate(nil)
				continue
			}

			err := p.replicateKeyToRegion(ctx, &req, keyID, region, primaryClient, replicaClient)
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				log.Debug("Key replicated")
				backoff = backoffMin
				p.notifyReplicate(nil)
				continue
			}

			delay := replicaPollInterval
			if !errors.Is(err, errReplicaCreating) || p.hooks.clk.Now().Sub(req.creatingSince) >= replicaCreatingTimeout {
				log.Error("Failed to replicate key", reasonTag, err)
				delay = backoff
				backoff = min(backoff*2, backoffMax)
			}

			queue.retry(req)
			timer := p.hooks.clk.Timer(delay)
			p.notifyReplicate(err)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}
}

func (p *Plugin) refreshReplicaMetadata(ctx context.Context, region string, client kmsClient) {
	p.mu.RLock()
	entries := make([]keyEntry, 0, len(p.entries))
	for _, entry := range p.entries {
		if entry.MultiRegion {
			entries = append(entries, entry)
		}
	}
	tagBased := p.useTagBasedDiscovery
	p.mu.RUnlock()

	for _, entry := range entries {
		keyID, _ := parseKeyIDFromArn(entry.Arn)
		targetArn, exists, err := replicaAliasTarget(ctx, client, entry.AliasName)
		log := p.log.With(replicaTag, region, aliasNameTag, entry.AliasName)
		if err != nil {
			log.Error("Failed to look up replica alias for refresh", reasonTag, err)
			continue
		}
		targetID, validTarget := parseKeyIDFromArn(targetArn)
		if !exists || !validTarget || targetID != keyID || !p.isCurrentKey(entry.PublicKey.Id, entry.Arn) {
			continue
		}

		_, err = client.UpdateAlias(ctx, &kms.UpdateAliasInput{
			AliasName:   aws.String(entry.AliasName),
			TargetKeyId: aws.String(targetArn),
		})
		if err != nil {
			log.Error("Failed to refresh replica alias", reasonTag, err)
		}
		if tagBased {
			if err := p.updateLastUpdateTag(ctx, client, targetArn); err != nil {
				log.Error("Failed to update replica last-update tag", reasonTag, err)
			}
		}
	}
}

func (p *Plugin) replicateKeyToRegion(ctx context.Context, req *replicateRequest, keyID, region string, primaryClient, replicaClient kmsClient) error {
	log := p.log.With(keyArnTag, req.keyArn, replicaTag, region)

	p.mu.RLock()
	tags := p.tagsForKey(req.spireKeyID)
	p.mu.RUnlock()

	var replicaMetadata *types.KeyMetadata
	var alreadyExistsErr *types.AlreadyExistsException
	if req.creatingSince.IsZero() {
		replicaResp, err := primaryClient.ReplicateKey(ctx, &kms.ReplicateKeyInput{
			KeyId:         aws.String(req.keyArn),
			ReplicaRegion: aws.String(region),
			Description:   aws.String(req.description),
			Policy:        req.policy,
			Tags:          tags,
		})
		switch {
		case err == nil:
			if replicaResp == nil || replicaResp.ReplicaKeyMetadata == nil {
				return errors.New("malformed replicate key response: missing replica key metadata")
			}
			replicaMetadata = replicaResp.ReplicaKeyMetadata
			log.Debug("Replica key created")
		case !errors.As(err, &alreadyExistsErr):
			return fmt.Errorf("replicating key: %w", err)
		}
	}

	replicaAlreadyExists := replicaMetadata == nil
	if replicaAlreadyExists {
		describeResp, err := replicaClient.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(keyID)})
		if err != nil {
			var notFoundErr *types.NotFoundException
			if !req.creatingSince.IsZero() && errors.As(err, &notFoundErr) {
				if p.hooks.clk.Now().Sub(req.creatingSince) < replicaCreatingTimeout {
					return errReplicaCreating
				}
				req.creatingSince = time.Time{}
			}
			return fmt.Errorf("describing existing replica: %w", err)
		}
		if describeResp == nil || describeResp.KeyMetadata == nil {
			return errors.New("malformed describe key response: missing replica key metadata")
		}
		replicaMetadata = describeResp.KeyMetadata
	}

	if replicaMetadata.KeyState == types.KeyStateCreating {
		if req.creatingSince.IsZero() {
			req.creatingSince = p.hooks.clk.Now()
		}
		return errReplicaCreating
	}
	replicaArn, err := enabledReplicaArn(replicaMetadata)
	if err != nil {
		return err
	}
	if !p.isCurrentKey(req.spireKeyID, req.keyArn) {
		return nil
	}

	if replicaAlreadyExists && len(tags) > 0 {
		_, err = replicaClient.TagResource(ctx, &kms.TagResourceInput{
			KeyId: aws.String(replicaArn),
			Tags:  tags,
		})
		if err != nil {
			return fmt.Errorf("tagging existing replica: %w", err)
		}
	}

	aliasTargetArn, aliasExists, err := replicaAliasTarget(ctx, replicaClient, req.aliasName)
	if err != nil {
		return err
	}
	if !aliasExists {
		_, err = replicaClient.CreateAlias(ctx, &kms.CreateAliasInput{
			AliasName:   aws.String(req.aliasName),
			TargetKeyId: aws.String(replicaArn),
		})
		switch {
		case err == nil:
		case errors.As(err, &alreadyExistsErr):
			aliasTargetArn, aliasExists, err = replicaAliasTarget(ctx, replicaClient, req.aliasName)
			if err != nil {
				return err
			}
			if !aliasExists {
				return errors.New("replica alias exists but its target cannot be found")
			}
		default:
			return fmt.Errorf("creating replica alias: %w", err)
		}
	}

	if aliasExists && aliasTargetArn != replicaArn {
		_, err = replicaClient.UpdateAlias(ctx, &kms.UpdateAliasInput{
			AliasName:   aws.String(req.aliasName),
			TargetKeyId: aws.String(replicaArn),
		})
		if err != nil {
			return fmt.Errorf("updating replica alias: %w", err)
		}
		req.supersededKeyArns = append(req.supersededKeyArns, aliasTargetArn)
	}

	return p.deleteSupersededReplicas(ctx, req, replicaArn, region, replicaClient)
}

func enabledReplicaArn(metadata *types.KeyMetadata) (string, error) {
	if metadata == nil || metadata.Arn == nil {
		return "", errors.New("malformed replica key metadata: missing arn")
	}
	if metadata.KeyState != types.KeyStateEnabled {
		return "", fmt.Errorf("replica key is not enabled: state=%q", metadata.KeyState)
	}
	return *metadata.Arn, nil
}

func replicaAliasTarget(ctx context.Context, replicaClient kmsClient, aliasName string) (string, bool, error) {
	describeResp, err := replicaClient.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(aliasName)})
	var notFoundErr *types.NotFoundException
	switch {
	case errors.As(err, &notFoundErr):
		return "", false, nil
	case err != nil:
		return "", false, fmt.Errorf("describing replica alias target: %w", err)
	case describeResp == nil || describeResp.KeyMetadata == nil || describeResp.KeyMetadata.Arn == nil:
		return "", false, errors.New("malformed describe key response for replica alias")
	default:
		return *describeResp.KeyMetadata.Arn, true, nil
	}
}

func (p *Plugin) deleteSupersededReplicas(ctx context.Context, req *replicateRequest, replicaArn, region string, replicaClient kmsClient) error {
	currentKeyID, ok := parseKeyIDFromArn(replicaArn)
	if !ok {
		return errors.New("unable to determine current replica key id")
	}
	seen := make(map[string]struct{}, len(req.supersededKeyArns))
	for _, keyArn := range req.supersededKeyArns {
		keyID, ok := parseKeyIDFromArn(keyArn)
		if !ok {
			p.log.Error("Unable to determine key id for replica deletion", keyArnTag, keyArn)
			continue
		}
		if keyID == currentKeyID {
			continue
		}
		if _, ok := seen[keyID]; ok {
			continue
		}
		seen[keyID] = struct{}{}
		if err := p.deleteSupersededReplica(ctx, keyArn, keyID, region, replicaClient); err != nil {
			return err
		}
	}
	return nil
}

func (p *Plugin) deleteSupersededReplica(ctx context.Context, keyArn, keyID, region string, replicaClient kmsClient) error {
	_, err := replicaClient.ScheduleKeyDeletion(ctx, &kms.ScheduleKeyDeletionInput{
		KeyId:               aws.String(keyID),
		PendingWindowInDays: aws.Int32(7),
	})

	var notFoundErr *types.NotFoundException
	var invalidStateErr *types.KMSInvalidStateException
	switch {
	case err == nil:
		p.log.Debug("Superseded replica key scheduled for deletion", keyArnTag, keyArn, replicaTag, region)
		return nil
	case errors.As(err, &notFoundErr):
		// Never replicated into this region, or already gone.
		return nil
	case errors.As(err, &invalidStateErr):
		out, describeErr := replicaClient.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(keyID)})
		switch {
		case errors.As(describeErr, &notFoundErr):
			return nil
		case describeErr != nil:
			return fmt.Errorf("describing superseded replica: %w", describeErr)
		case out != nil && out.KeyMetadata != nil:
			switch out.KeyMetadata.KeyState {
			case types.KeyStatePendingDeletion, types.KeyStatePendingReplicaDeletion:
				return nil
			}
		}
	}
	return fmt.Errorf("scheduling superseded replica for deletion: %w", err)
}

// parseKeyIDFromArn extracts the key id from a KMS key ARN. Related multi-Region
// keys share a key id, so a replica can be addressed by the primary's key id
// through the replica region's client.
func parseKeyIDFromArn(keyArn string) (string, bool) {
	_, keyID, found := strings.Cut(keyArn, ":key/")
	return keyID, found
}

// scheduleDeleteTask ia a long-running task that deletes keys that were rotated
func (p *Plugin) scheduleDeleteTask(ctx context.Context) {
	backoffMin := 1 * time.Second
	backoffMax := 60 * time.Second
	backoff := backoffMin

	for {
		select {
		case <-ctx.Done():
			return
		case keyArn := <-p.scheduleDelete:
			log := p.log.With(keyArnTag, keyArn)
			_, err := p.kmsClient.ScheduleKeyDeletion(ctx, &kms.ScheduleKeyDeletionInput{
				KeyId:               aws.String(keyArn),
				PendingWindowInDays: aws.Int32(keyDeletionPendingWindowDays),
			})

			if err == nil {
				log.Debug("Key deleted")
				backoff = backoffMin
				p.notifyDelete(nil)
				continue
			}

			if _, ok := errors.AsType[*types.NotFoundException](err); ok {
				log.Error("Failed to schedule key deletion", reasonTag, "No such key")
				p.notifyDelete(err)
				continue
			}

			if _, ok := errors.AsType[*types.InvalidArnException](err); ok {
				log.Error("Failed to schedule key deletion", reasonTag, "Invalid ARN")
				p.notifyDelete(err)
				continue
			}

			if _, ok := errors.AsType[*types.KMSInvalidStateException](err); ok {
				log.Error("Failed to schedule key deletion", reasonTag, "Key was on invalid state for deletion")
				p.notifyDelete(err)
				continue
			}

			log.Error("It was not possible to schedule key for deletion", reasonTag, err)
			select {
			case p.scheduleDelete <- keyArn:
				log.Debug("Key re-enqueued for deletion")
			default:
				log.Error("Failed to re-enqueue key for deletion")
			}
			p.notifyDelete(nil)
			backoff = min(backoff*2, backoffMax)
			p.hooks.clk.Sleep(backoff)
		}
	}
}

// refreshAliasesTask will update the alias of all keys in the cache every 6 hours.
// Aliases will be updated to the same key they already have.
// The consequence of this is that the field LastUpdatedDate in each alias belonging to the server will be set to the current date.
// This is all with the goal of being able to detect keys that are not in use by any server.
func (p *Plugin) refreshAliasesTask(ctx context.Context) {
	ticker := p.hooks.clk.Ticker(refreshAliasesFrequency)
	defer ticker.Stop()

	p.notifyRefreshAliases(nil)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := p.refreshAliases(ctx)
			p.notifyRefreshAliases(err)
		}
	}
}

func (p *Plugin) refreshAliases(ctx context.Context) error {
	p.log.Debug("Refreshing aliases")
	p.mu.RLock()
	defer p.mu.RUnlock()
	var errs []string
	for _, entry := range p.entries {
		// Resolve the alias's current target to avoid reverting a rotation
		// performed by another replica sharing the same key_identifier_value.
		describeResp, err := p.kmsClient.DescribeKey(ctx, &kms.DescribeKeyInput{
			KeyId: aws.String(entry.AliasName),
		})
		if err != nil {
			p.log.Error("Failed to describe key for alias refresh", aliasNameTag, entry.AliasName, reasonTag, err)
			errs = append(errs, err.Error())
			continue
		}
		if describeResp == nil || describeResp.KeyMetadata == nil || describeResp.KeyMetadata.Arn == nil {
			p.log.Error("Malformed describe key response during alias refresh", aliasNameTag, entry.AliasName)
			errs = append(errs, fmt.Sprintf("malformed describe key response for alias %q", entry.AliasName))
			continue
		}

		currentArn := *describeResp.KeyMetadata.Arn
		if currentArn != entry.Arn {
			p.log.Warn("Alias target differs from cache, skipping refresh to avoid reverting a rotation",
				aliasNameTag, entry.AliasName, "cached_arn", entry.Arn, "current_arn", currentArn)
			continue
		}

		_, err = p.kmsClient.UpdateAlias(ctx, &kms.UpdateAliasInput{
			AliasName:   &entry.AliasName,
			TargetKeyId: &entry.Arn,
		})
		if err != nil {
			p.log.Error("Failed to refresh alias", aliasNameTag, entry.AliasName, keyArnTag, entry.Arn, reasonTag, err)
			errs = append(errs, err.Error())
		}
	}

	if errs != nil {
		return errors.New(strings.Join(errs, ": "))
	}
	return nil
}

// disposeAliasesTask will be run every 24hs.
// It will delete aliases that have a LastUpdatedDate value older than two weeks.
// It will also delete the keys associated with them.
// It will only delete aliases belonging to the current trust domain but not the current server.
// disposeAliasesTask relies on how aliases are built with prefixes to do all this.
// Alias example: `alias/SPIRE_SERVER/{TRUST_DOMAIN}/{SERVER_ID}/{KEY_ID}`
func (p *Plugin) disposeAliasesTask(ctx context.Context) {
	ticker := p.hooks.clk.Ticker(disposeAliasesFrequency)
	defer ticker.Stop()

	p.notifyDisposeAliases(nil)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := p.disposeAliases(ctx)
			p.notifyDisposeAliases(err)
		}
	}
}

func (p *Plugin) disposeAliases(ctx context.Context) error {
	p.log.Debug("Looking for aliases in trust domain to dispose")
	paginator := kms.NewListAliasesPaginator(p.kmsClient, &kms.ListAliasesInput{Limit: aws.Int32(100)})
	var errs []string

	for {
		aliasesResp, err := paginator.NextPage(ctx)
		switch {
		case err != nil:
			p.log.Error("Failed to fetch aliases to dispose", reasonTag, err)
			return err
		case aliasesResp == nil:
			p.log.Error("Failed to fetch aliases to dispose: nil response")
			return err
		}

		for _, alias := range aliasesResp.Aliases {
			switch {
			case alias.AliasName == nil || alias.LastUpdatedDate == nil || alias.AliasArn == nil:
				continue
				// if alias does not belong to trust domain skip
			case !strings.HasPrefix(*alias.AliasName, p.aliasPrefixForTrustDomain()):
				continue
			// if alias belongs to current server skip
			case strings.HasPrefix(*alias.AliasName, p.aliasPrefixForServer()):
				continue
			}

			now := p.hooks.clk.Now()
			diff := now.Sub(*alias.LastUpdatedDate)
			if diff < aliasThreshold {
				continue
			}
			log := p.log.With(aliasNameTag, alias.AliasName)
			log.Debug("Found alias in trust domain beyond threshold")

			describeResp, err := p.kmsClient.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: alias.AliasArn})
			switch {
			case err != nil:
				log.Error("Failed to clean up old KMS keys.", reasonTag, fmt.Errorf("AWS API DescribeKey failed: %w", err))
				errs = append(errs, err.Error())
				continue
			case describeResp == nil || describeResp.KeyMetadata == nil || describeResp.KeyMetadata.Arn == nil:
				log.Error("Failed to clean up old KMS keys", reasonTag, "Missing data in AWS API DescribeKey response")
				continue
			case !describeResp.KeyMetadata.Enabled:
				continue
			}
			log = log.With(keyArnTag, *describeResp.KeyMetadata.Arn)

			_, err = p.kmsClient.DeleteAlias(ctx, &kms.DeleteAliasInput{AliasName: alias.AliasName})
			if err != nil {
				log.Error("Failed to clean up old KMS keys.", reasonTag, fmt.Errorf("AWS API DeleteAlias failed: %w", err))
				errs = append(errs, err.Error())
				continue
			}

			select {
			case p.scheduleDelete <- *describeResp.KeyMetadata.Arn:
				log.Debug("Key enqueued for deletion")
			default:
				log.Error("Failed to enqueue key for deletion")
			}
		}

		if !paginator.HasMorePages() {
			break
		}
	}

	if errs != nil {
		return errors.New(strings.Join(errs, ": "))
	}

	return nil
}

// disposeKeysTask will be run every 48hs.
// It will delete keys that have a CreationDate value older than 48hs.
// It will only delete keys belonging to the current trust domain and without an alias.
// disposeKeysTask relies on how the keys description is built to do all this.
// Key description example: `SPIRE_SERVER_KEY/{TRUST_DOMAIN}/{KEY_ID}`
// Keys belonging to a server should never be without an alias.
// The goal of this task is to remove keys that ended in this invalid state during a failure on alias assignment.
func (p *Plugin) disposeKeysTask(ctx context.Context) {
	ticker := p.hooks.clk.Ticker(disposeKeysFrequency)
	defer ticker.Stop()

	p.notifyDisposeKeys(nil)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := p.disposeKeys(ctx)
			p.notifyDisposeKeys(err)
		}
	}
}

func (p *Plugin) disposeKeys(ctx context.Context) error {
	p.log.Debug("Looking for keys in trust domain to dispose")
	paginator := kms.NewListKeysPaginator(p.kmsClient, &kms.ListKeysInput{Limit: aws.Int32(1000)})
	var errs []string

	for {
		keysResp, err := paginator.NextPage(ctx)
		switch {
		case err != nil:
			p.log.Error("Failed to fetch keys to dispose", reasonTag, err)
			return err
		case keysResp == nil:
			p.log.Error("Failed to fetch keys to dispose: nil response")
			return err
		}

		for _, key := range keysResp.Keys {
			if key.KeyArn == nil {
				continue
			}

			log := p.log.With(keyArnTag, key.KeyArn)

			describeResp, err := p.kmsClient.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: key.KeyArn})
			switch {
			case err != nil:
				log.Error("Failed to describe key to dispose", reasonTag, err)
				errs = append(errs, err.Error())
				continue
			case describeResp == nil ||
				describeResp.KeyMetadata == nil ||
				describeResp.KeyMetadata.Description == nil ||
				describeResp.KeyMetadata.CreationDate == nil:
				log.Error("Malformed describe key response while trying to dispose")
				continue
			case !describeResp.KeyMetadata.Enabled:
				continue
			}

			// if key does not belong to trust domain, skip it
			if !strings.HasPrefix(*describeResp.KeyMetadata.Description, p.descriptionPrefixForTrustDomain()) {
				continue
			}

			// if key has alias, skip it
			aliasesResp, err := p.kmsClient.ListAliases(ctx, &kms.ListAliasesInput{KeyId: key.KeyArn, Limit: aws.Int32(1)})
			switch {
			case err != nil:
				log.Error("Failed to fetch alias for key", reasonTag, err)
				errs = append(errs, err.Error())
				continue
			case aliasesResp == nil || len(aliasesResp.Aliases) > 0:
				continue
			}

			now := p.hooks.clk.Now()
			diff := now.Sub(*describeResp.KeyMetadata.CreationDate)
			if diff < keyThreshold {
				continue
			}

			log.Debug("Found key in trust domain beyond threshold")

			select {
			case p.scheduleDelete <- *describeResp.KeyMetadata.Arn:
				log.Debug("Key enqueued for deletion")
			default:
				log.Error("Failed to enqueue key for deletion")
			}
		}

		if !paginator.HasMorePages() {
			break
		}
	}
	if errs != nil {
		return errors.New(strings.Join(errs, ": "))
	}

	return nil
}

func (p *Plugin) aliasFromSpireKeyID(spireKeyID string) string {
	return path.Join(p.aliasPrefixForServer(), encodeKeyID(spireKeyID))
}

func (p *Plugin) descriptionFromSpireKeyID(spireKeyID string) string {
	return path.Join(p.descriptionPrefixForTrustDomain(), spireKeyID)
}

func (p *Plugin) descriptionPrefixForTrustDomain() string {
	trustDomain := sanitizeTrustDomain(p.trustDomain)
	return path.Join("SPIRE_SERVER_KEY/", trustDomain)
}

func (p *Plugin) aliasPrefixForServer() string {
	return path.Join(p.aliasPrefixForTrustDomain(), p.serverID)
}

func (p *Plugin) aliasPrefixForTrustDomain() string {
	trustDomain := sanitizeTrustDomain(p.trustDomain)
	return path.Join(aliasPrefix, trustDomain)
}

func (p *Plugin) notifyDelete(err error) {
	if p.hooks.scheduleDeleteSignal != nil {
		p.hooks.scheduleDeleteSignal <- err
	}
}

func (p *Plugin) notifyReplicate(err error) {
	if p.hooks.replicateSignal != nil {
		p.hooks.replicateSignal <- err
	}
}

func (p *Plugin) notifyRefreshAliases(err error) {
	if p.hooks.refreshAliasesSignal != nil {
		p.hooks.refreshAliasesSignal <- err
	}
}

func (p *Plugin) notifyDisposeAliases(err error) {
	if p.hooks.disposeAliasesSignal != nil {
		p.hooks.disposeAliasesSignal <- err
	}
}

func (p *Plugin) notifyDisposeKeys(err error) {
	if p.hooks.disposeKeysSignal != nil {
		p.hooks.disposeKeysSignal <- err
	}
}

func (p *Plugin) createDefaultPolicy(ctx context.Context, client stsClient) (*string, error) {
	result, err := client.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, fmt.Errorf("cannot get caller identity: %w", err)
	}

	accountID := *result.Account
	roleName, err := roleNameFromARN(*result.Arn)
	if err != nil {
		// the server has not assumed any role, use default KMS policy and log a warn message
		p.log.Warn("In a future version of SPIRE, it will be mandatory for the SPIRE servers to assume an AWS IAM Role when using the default AWS KMS key policy. Please assign an IAM role to this SPIRE Server instance.", reasonTag, err)
		return nil, nil
	}

	policy := fmt.Sprintf(`
{
	"Version": "2012-10-17",
	"Statement": [
		{
			"Sid": "Allow full access to the SPIRE Server role",
			"Effect": "Allow",
			"Principal": {
				"AWS": "arn:aws:iam::%s:role/%s"
			},
			"Action": "kms:*",
			"Resource": "*"
		},
		{
			"Sid": "Allow KMS console to display the key and policy",
			"Effect": "Allow",
			"Principal": {
			    "AWS": "arn:aws:iam::%s:root"
			},
			"Action": [
				"kms:Describe*",
				"kms:List*",
				"kms:Get*"
			],
			"Resource": "*"
		}
	]
}`,
		accountID, roleName, accountID)

	return &policy, nil
}

// roleNameFromARN returns the role name included in an ARN. If no role name exist
// an error is returned.
// ARN example: "arn:aws:sts::123456789:assumed-role/the-role-name/i-0001f4f25acfd1234",
func roleNameFromARN(arn string) (string, error) {
	arnSegments := strings.Split(arn, ":")
	lastSegment := arnSegments[len(arnSegments)-1]

	resource := strings.Split(lastSegment, "/")
	if len(resource) < 2 {
		return "", fmt.Errorf("incomplete resource, expected 'resource-type/resource-id' but got %q", lastSegment)
	}

	resourceType := resource[0]
	if resourceType != "assumed-role" {
		return "", fmt.Errorf("arn does not contain an assumed role: %q", arn)
	}

	roleName := resource[1]

	return roleName, nil
}

func sanitizeTrustDomain(trustDomain string) string {
	return strings.ReplaceAll(trustDomain, ".", "_")
}

func signingAlgorithmForKMS(keyType keymanagerv1.KeyType, signerOpts any) (types.SigningAlgorithmSpec, error) {
	var (
		hashAlgo keymanagerv1.HashAlgorithm
		isPSS    bool
	)

	switch opts := signerOpts.(type) {
	case *keymanagerv1.SignDataRequest_HashAlgorithm:
		hashAlgo = opts.HashAlgorithm
		isPSS = false
	case *keymanagerv1.SignDataRequest_PssOptions:
		if opts.PssOptions == nil {
			return "", errors.New("PSS options are required")
		}
		hashAlgo = opts.PssOptions.HashAlgorithm
		isPSS = true
		// opts.PssOptions.SaltLength is handled by KMS. The salt length matches the bits of the hashing algorithm.
	default:
		return "", fmt.Errorf("unsupported signer opts type %T", opts)
	}

	isRSA := keyType == keymanagerv1.KeyType_RSA_2048 || keyType == keymanagerv1.KeyType_RSA_4096

	switch {
	case isMLDSA(keyType) && (isPSS || hashAlgo != keymanagerv1.HashAlgorithm_UNSPECIFIED_HASH_ALGORITHM):
		return "", errors.New("hash algorithm must be unspecified for ML-DSA keys")
	case isMLDSA(keyType):
		return types.SigningAlgorithmSpecMlDsaShake256, nil
	case hashAlgo == keymanagerv1.HashAlgorithm_UNSPECIFIED_HASH_ALGORITHM:
		return "", errors.New("hash algorithm is required")
	case keyType == keymanagerv1.KeyType_EC_P256 && hashAlgo == keymanagerv1.HashAlgorithm_SHA256:
		return types.SigningAlgorithmSpecEcdsaSha256, nil
	case keyType == keymanagerv1.KeyType_EC_P384 && hashAlgo == keymanagerv1.HashAlgorithm_SHA384:
		return types.SigningAlgorithmSpecEcdsaSha384, nil
	case isRSA && !isPSS && hashAlgo == keymanagerv1.HashAlgorithm_SHA256:
		return types.SigningAlgorithmSpecRsassaPkcs1V15Sha256, nil
	case isRSA && !isPSS && hashAlgo == keymanagerv1.HashAlgorithm_SHA384:
		return types.SigningAlgorithmSpecRsassaPkcs1V15Sha384, nil
	case isRSA && !isPSS && hashAlgo == keymanagerv1.HashAlgorithm_SHA512:
		return types.SigningAlgorithmSpecRsassaPkcs1V15Sha512, nil
	case isRSA && isPSS && hashAlgo == keymanagerv1.HashAlgorithm_SHA256:
		return types.SigningAlgorithmSpecRsassaPssSha256, nil
	case isRSA && isPSS && hashAlgo == keymanagerv1.HashAlgorithm_SHA384:
		return types.SigningAlgorithmSpecRsassaPssSha384, nil
	case isRSA && isPSS && hashAlgo == keymanagerv1.HashAlgorithm_SHA512:
		return types.SigningAlgorithmSpecRsassaPssSha512, nil
	default:
		return "", fmt.Errorf("unsupported combination of keytype: %v and hashing algorithm: %v", keyType, hashAlgo)
	}
}

func keyTypeFromKeySpec(keySpec types.KeySpec) (keymanagerv1.KeyType, bool) {
	switch keySpec {
	case types.KeySpecRsa2048:
		return keymanagerv1.KeyType_RSA_2048, true
	case types.KeySpecRsa4096:
		return keymanagerv1.KeyType_RSA_4096, true
	case types.KeySpecEccNistP256:
		return keymanagerv1.KeyType_EC_P256, true
	case types.KeySpecEccNistP384:
		return keymanagerv1.KeyType_EC_P384, true
	case types.KeySpecMlDsa44:
		return keymanagerv1.KeyType_ML_DSA_44, true
	case types.KeySpecMlDsa65:
		return keymanagerv1.KeyType_ML_DSA_65, true
	case types.KeySpecMlDsa87:
		return keymanagerv1.KeyType_ML_DSA_87, true
	default:
		return keymanagerv1.KeyType_UNSPECIFIED_KEY_TYPE, false
	}
}

func keySpecFromKeyType(keyType keymanagerv1.KeyType) (types.KeySpec, bool) {
	switch keyType {
	case keymanagerv1.KeyType_RSA_2048:
		return types.KeySpecRsa2048, true
	case keymanagerv1.KeyType_RSA_4096:
		return types.KeySpecRsa4096, true
	case keymanagerv1.KeyType_EC_P256:
		return types.KeySpecEccNistP256, true
	case keymanagerv1.KeyType_EC_P384:
		return types.KeySpecEccNistP384, true
	case keymanagerv1.KeyType_ML_DSA_44:
		return types.KeySpecMlDsa44, true
	case keymanagerv1.KeyType_ML_DSA_65:
		return types.KeySpecMlDsa65, true
	case keymanagerv1.KeyType_ML_DSA_87:
		return types.KeySpecMlDsa87, true
	default:
		return "", false
	}
}

func isMLDSA(keyType keymanagerv1.KeyType) bool {
	_, ok := mldsaParametersFromKeyType(keyType)
	return ok
}

func mldsaParametersFromKeyType(keyType keymanagerv1.KeyType) (mldsa.Parameters, bool) {
	switch keyType {
	case keymanagerv1.KeyType_ML_DSA_44:
		return mldsa.MLDSA44(), true
	case keymanagerv1.KeyType_ML_DSA_65:
		return mldsa.MLDSA65(), true
	case keymanagerv1.KeyType_ML_DSA_87:
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}

func getOrCreateServerID(idPath string) (string, error) {
	// get id from path
	data, err := os.ReadFile(idPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return createServerID(idPath)
	case err != nil:
		return "", status.Errorf(codes.Internal, "failed to read server id from path: %v", err)
	}

	// validate what we got is a uuid
	serverID, err := uuid.FromString(string(data))
	if err != nil {
		return "", status.Errorf(codes.Internal, "failed to parse server id from path: %v", err)
	}
	return serverID.String(), nil
}

func createServerID(idPath string) (string, error) {
	// generate id
	u, err := uuid.NewV4()
	if err != nil {
		return "", status.Errorf(codes.Internal, "failed to generate id for server: %v", err)
	}
	id := u.String()

	// persist id
	err = diskutil.WritePrivateFile(idPath, []byte(id))
	if err != nil {
		return "", status.Errorf(codes.Internal, "failed to persist server id on path: %v", err)
	}
	return id, nil
}

// newKeyEntry builds a keyEntry for the given KMS key. For ML-DSA keys, it
// also validates and keeps the parsed public key, which is needed to build
// the external μ message representative when signing.
func newKeyEntry(arn, aliasName, spireKeyID string, keyType keymanagerv1.KeyType, pkixData []byte) (*keyEntry, error) {
	entry := &keyEntry{
		Arn:       arn,
		AliasName: aliasName,
		PublicKey: &keymanagerv1.PublicKey{
			Id:          spireKeyID,
			Type:        keyType,
			PkixData:    pkixData,
			Fingerprint: makeFingerprint(pkixData),
		},
	}

	params, ok := mldsaParametersFromKeyType(keyType)
	if !ok {
		return entry, nil
	}

	mldsaPub, err := parseMLDSAPublicKey(keyType, params, pkixData)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "invalid public key for key %q: %v", arn, err)
	}

	entry.mldsaPublicKey = mldsaPub
	return entry, nil
}

func parseMLDSAPublicKey(keyType keymanagerv1.KeyType, params mldsa.Parameters, pkixData []byte) (*mldsa.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(pkixData)
	if err != nil {
		return nil, fmt.Errorf("unable to parse ML-DSA public key: %w", err)
	}
	mldsaPub, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("expected ML-DSA public key for key type %v but got %T", keyType, pub)
	}
	if mldsaPub.Parameters() != params {
		return nil, fmt.Errorf("ML-DSA public key parameters %s do not match key type %v", mldsaPub.Parameters(), keyType)
	}
	return mldsaPub, nil
}

func makeFingerprint(pkixData []byte) string {
	s := sha256.Sum256(pkixData)
	return hex.EncodeToString(s[:])
}

func validateTags(tags map[string]string) error {
	const maxTags = 50
	if len(tags) > maxTags {
		return fmt.Errorf("too many tags: %d tags exceed AWS limit of 50", len(tags))
	}

	for key, value := range tags {
		if key == "" {
			return errors.New("tag key cannot be empty")
		}
		if len(key) > 128 {
			return fmt.Errorf("tag key %q exceeds maximum length of 128 characters", key)
		}
		if strings.HasPrefix(strings.ToLower(key), "aws:") {
			return fmt.Errorf("tag key %q uses reserved prefix 'aws:'", key)
		}
		if strings.HasPrefix(strings.ToLower(key), "spire-") {
			return fmt.Errorf("tag key %q uses reserved prefix 'spire-'", key)
		}
		if !validTagKeyPattern.MatchString(key) {
			return fmt.Errorf("tag key %q contains invalid characters (allowed: letters, numbers, spaces, + - = . _ : / @)", key)
		}

		if len(value) > 256 {
			return fmt.Errorf("tag value for key %q exceeds maximum length of 256 characters", key)
		}
		if !validTagValuePattern.MatchString(value) {
			return fmt.Errorf("tag value for key %q contains invalid characters (allowed: letters, numbers, spaces, + - = . _ : / @)", key)
		}
	}

	return nil
}

func buildKeyTags(tags map[string]string) []types.Tag {
	keyTags := make([]types.Tag, 0, len(tags))

	for key, value := range tags {
		keyTags = append(keyTags, types.Tag{
			TagKey:   aws.String(key),
			TagValue: aws.String(value),
		})
	}

	return keyTags
}

// buildSPIRETags creates the SPIRE-specific tags that are added to all KMS keys
// at creation time. These tags enable efficient key discovery via the AWS
// Resource Groups Tagging API.
//
// Note: spire-last-update is intentionally omitted here. It is stamped
// separately at key creation and during migration (with the current
// timestamp) and refreshed on a regular schedule by keepActiveKeys.
func (p *Plugin) buildSPIRETags(serverID, trustDomain string) []types.Tag {
	return []types.Tag{
		{
			TagKey:   aws.String(tagKeyServerTD),
			TagValue: aws.String(trustDomain),
		},
		{
			TagKey:   aws.String(tagKeyServerID),
			TagValue: aws.String(serverID),
		},
		{
			TagKey:   aws.String(tagKeyActive),
			TagValue: aws.String("true"),
		},
	}
}

// encodeKeyID maps "." and "+" characters to the asciihex value using "_" as
// escape character. Currently, KMS does not support those characters to be used
// as alias name.
func encodeKeyID(keyID string) string {
	keyID = strings.ReplaceAll(keyID, ".", "_2e")
	keyID = strings.ReplaceAll(keyID, "+", "_2b")
	return keyID
}

// decodeKeyID decodes "." and "+" from the asciihex value using "_" as
// escape character.
func decodeKeyID(keyID string) string {
	keyID = strings.ReplaceAll(keyID, "_2e", ".")
	keyID = strings.ReplaceAll(keyID, "_2b", "+")
	return keyID
}

// keepActiveKeysTask updates the spire-last-update tag on all managed keys every 6 hours.
// This allows detection of keys that are no longer in use by any server.
// This task only runs when tag-based discovery is enabled.
func (p *Plugin) keepActiveKeysTask(ctx context.Context) {
	ticker := p.hooks.clk.Ticker(keepActiveKeysFrequency)
	defer ticker.Stop()

	p.notifyKeepActiveKeys(nil)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := p.keepActiveKeys(ctx)
			p.notifyKeepActiveKeys(err)
		}
	}
}

// keepActiveKeys updates the last-update tag on all keys managed by this server.
func (p *Plugin) keepActiveKeys(ctx context.Context) error {
	p.log.Debug("Updating last-update tag on managed keys")

	// Snapshot entries under the lock so we don't hold it across network calls.
	p.mu.RLock()
	entries := make([]keyEntry, 0, len(p.entries))
	for _, e := range p.entries {
		entries = append(entries, e)
	}
	p.mu.RUnlock()

	var errs []string

	for _, entry := range entries {
		err := p.updateLastUpdateTag(ctx, p.kmsClient, entry.Arn)
		if err != nil {
			p.log.Error("Failed to update last-update tag", keyArnTag, entry.Arn, reasonTag, err)
			errs = append(errs, err.Error())
		}
	}

	if errs != nil {
		return errors.New(strings.Join(errs, ": "))
	}
	return nil
}

func (p *Plugin) updateLastUpdateTag(ctx context.Context, client kmsClient, arn string) error {
	_, err := client.TagResource(ctx, &kms.TagResourceInput{
		KeyId: aws.String(arn),
		Tags: []types.Tag{{
			TagKey:   aws.String(tagKeyLastUpdate),
			TagValue: aws.String(strconv.FormatInt(p.hooks.clk.Now().Unix(), 10)),
		}},
	})
	return err
}

// disposeKeysViaTagsTask finds and disposes of stale keys using tag-based filtering.
// This runs every 48 hours and looks for keys with spire-active=true but with
// a spire-last-update timestamp older than 2 weeks that don't belong to this server.
// This is the tag-based equivalent of disposeAliasesTask.
func (p *Plugin) disposeKeysViaTagsTask(ctx context.Context) {
	ticker := p.hooks.clk.Ticker(disposeKeysViaTagsFrequency)
	defer ticker.Stop()

	p.notifyDisposeKeys(nil)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := p.disposeKeysViaTags(ctx)
			p.notifyDisposeKeys(err)
		}
	}
}

// disposeKeysViaTags uses the AWS Resource Groups Tagging API to find stale keys.
func (p *Plugin) disposeKeysViaTags(ctx context.Context) error {
	p.log.Debug("Looking for stale keys to dispose using tag-based discovery")

	now := p.hooks.clk.Now()
	staleThreshold := now.Add(-keyThresholdForTagDiscovery).Unix()

	// Find all keys in this trust domain that are active
	tagFilters := []rgtatypes.TagFilter{
		{
			Key:    aws.String(tagKeyServerTD),
			Values: []string{p.trustDomain},
		},
		{
			Key:    aws.String(tagKeyActive),
			Values: []string{"true"},
		},
	}

	paginator := resourcegroupstaggingapi.NewGetResourcesPaginator(p.taggingClient, &resourcegroupstaggingapi.GetResourcesInput{
		ResourceTypeFilters: []string{"kms:key"},
		TagFilters:          tagFilters,
	})

	var errs []string
	for {
		resourcesResp, err := paginator.NextPage(ctx)
		switch {
		case err != nil:
			if permErr := tagGetResourcesPermissionError(err); permErr != nil {
				p.log.Error("Failed to fetch keys for disposal", reasonTag, permErr)
				return permErr
			}
			p.log.Error("Failed to fetch keys for disposal", reasonTag, err)
			return err
		case resourcesResp == nil:
			p.log.Error("Failed to fetch keys for disposal: nil response")
			return errors.New("nil response from tagging API")
		}

		for _, resource := range resourcesResp.ResourceTagMappingList {
			if resource.ResourceARN == nil {
				continue
			}

			keyArn := *resource.ResourceARN

			// Check if this key belongs to the current server
			var belongsToThisServer bool
			var lastUpdateTimestamp int64
			var hasLastUpdate bool
			var malformedTimestamp bool
			for _, tag := range resource.Tags {
				if tag.Key != nil && *tag.Key == tagKeyServerID && tag.Value != nil && *tag.Value == p.serverID {
					belongsToThisServer = true
				}
				if tag.Key != nil && *tag.Key == tagKeyLastUpdate && tag.Value != nil {
					ts, err := strconv.ParseInt(*tag.Value, 10, 64)
					if err != nil {
						malformedTimestamp = true
						continue
					}
					lastUpdateTimestamp = ts
					hasLastUpdate = true
				}
			}

			if malformedTimestamp && !hasLastUpdate {
				p.log.Warn("Malformed spire-last-update tag value, skipping key",
					keyArnTag, keyArn)
				continue
			}

			// Skip keys belonging to this server
			if belongsToThisServer {
				continue
			}

			// Skip keys that have been updated recently. A key with no
			// spire-last-update tag has lastUpdateTimestamp == 0 (the Unix
			// epoch), the oldest possible value, so it is treated as stale:
			// every key managed by the plugin is stamped at creation and
			// migration, and a missing value indicates an abandoned key.
			if lastUpdateTimestamp > staleThreshold {
				continue
			}

			log := p.log.With(keyArnTag, keyArn)
			log.Debug("Found stale key beyond threshold")

			// Schedule the key for deletion synchronously and only mark it
			// inactive once the deletion has been scheduled. Marking
			// spire-active=false drops the key from the GetResources(active=true)
			// filter, so doing it before the deletion is actually scheduled
			// could orphan the key if the server stops in between, and tag mode
			// has no creation-date orphan sweeper to fall back on like the
			// legacy alias path does.
			_, err := p.kmsClient.ScheduleKeyDeletion(ctx, &kms.ScheduleKeyDeletionInput{
				KeyId:               &keyArn,
				PendingWindowInDays: aws.Int32(keyDeletionPendingWindowDays),
			})
			// A key that is already pending deletion (for example, scheduled on
			// a previous cycle that stopped before marking it inactive) is
			// treated as success so the spire-active tag can still be cleared.
			// Any other error leaves the key active so it is retried next cycle.
			var invalidState *types.KMSInvalidStateException
			if err != nil && !errors.As(err, &invalidState) {
				log.Error("Failed to schedule key for deletion", reasonTag, err)
				errs = append(errs, err.Error())
				continue
			}
			log.Debug("Key scheduled for deletion")

			// Mark the key as inactive by updating the spire-active tag.
			_, err = p.kmsClient.TagResource(ctx, &kms.TagResourceInput{
				KeyId: &keyArn,
				Tags: []types.Tag{
					{
						TagKey:   aws.String(tagKeyActive),
						TagValue: aws.String("false"),
					},
				},
			})
			if err != nil {
				log.Error("Failed to mark key as inactive", reasonTag, err)
				errs = append(errs, err.Error())
			}
		}

		if !paginator.HasMorePages() {
			break
		}
	}

	if errs != nil {
		return errors.New(strings.Join(errs, ": "))
	}
	return nil
}

func (p *Plugin) notifyKeepActiveKeys(err error) {
	if p.hooks.keepActiveKeysSignal != nil {
		p.hooks.keepActiveKeysSignal <- err
	}
}
