package awskms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andres-erbsen/clock"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	rgtatypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/spiffe/spire/test/testkey"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type kmsClientFake struct {
	t                       *testing.T
	store                   fakeStore
	mu                      sync.RWMutex
	testKeys                testkey.Keys
	keyGenerator            testkey.Generator
	validAliasName          *regexp.Regexp
	createKeyErr            error
	describeKeyErr          error
	describeKeyMalformed    bool
	getPublicKeyErr         error
	getPublicKeyMalformed   bool
	listAliasesErr          error
	createAliasErr          error
	createAliasAppliedOnErr bool
	updateAliasErr          error
	scheduleKeyDeletionErr  error
	signErr                 error
	listKeysErr             error
	deleteAliasErr          error
	tagResourceErr          error
	replicateKeyErr         error
	replicateKeyState       types.KeyState
	tagResourceCalls        []kms.TagResourceInput
	replicateKeyCalls       []kms.ReplicateKeyInput

	// peers maps a replica region to the fake client standing in for KMS in
	// that region, so ReplicateKey can materialise the replica where the
	// plugin will look for it.
	peers                    map[string]*kmsClientFake
	createKeyCalls           []kms.CreateKeyInput
	scheduleKeyDeletionCalls []string

	expectedKeyPolicy *string
}

type stsClientFake struct {
	account string
	arn     string
	err     string
}

type taggingClientFake struct {
	mu        sync.RWMutex
	resources []rgtatypes.ResourceTagMapping
	err       error
}

func newKMSClientFake(t *testing.T, c *clock.Mock) *kmsClientFake {
	return &kmsClientFake{
		t:                 t,
		store:             newFakeStore(c),
		replicateKeyState: types.KeyStateEnabled,

		// Valid KMS alias name must match the expression below:
		// https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateAlias.html#API_CreateAlias_RequestSyntax
		validAliasName: regexp.MustCompile(`^alias/[a-zA-Z0-9/_-]+$`),
	}
}

func newSTSClientFake() *stsClientFake {
	return &stsClientFake{}
}

func newTaggingClientFake() *taggingClientFake {
	return &taggingClientFake{}
}

func (tc *taggingClientFake) GetResources(_ context.Context, _ *resourcegroupstaggingapi.GetResourcesInput, _ ...func(*resourcegroupstaggingapi.Options)) (*resourcegroupstaggingapi.GetResourcesOutput, error) {
	tc.mu.RLock()
	defer tc.mu.RUnlock()
	if tc.err != nil {
		return nil, tc.err
	}
	return &resourcegroupstaggingapi.GetResourcesOutput{
		ResourceTagMappingList: tc.resources,
	}, nil
}

func (tc *taggingClientFake) setResources(resources []rgtatypes.ResourceTagMapping) {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	tc.resources = resources
}

func (tc *taggingClientFake) setErr(err error) {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	tc.err = err
}

func (s *stsClientFake) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if s.err != "" {
		return nil, errors.New(s.err)
	}

	return &sts.GetCallerIdentityOutput{
		Account: &s.account,
		Arn:     &s.arn,
	}, nil
}

func (s *stsClientFake) setGetCallerIdentityErr(err string) {
	s.err = err
}

func (s *stsClientFake) setGetCallerIdentityAccount(account string) {
	s.account = account
}

func (s *stsClientFake) setGetCallerIdentityArn(arn string) {
	s.arn = arn
}

func (k *kmsClientFake) setExpectedKeyPolicy(keyPolicy *string) {
	k.expectedKeyPolicy = keyPolicy
}

func (k *kmsClientFake) CreateKey(_ context.Context, input *kms.CreateKeyInput, _ ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.createKeyErr != nil {
		return nil, k.createKeyErr
	}

	k.createKeyCalls = append(k.createKeyCalls, *input)

	switch k.expectedKeyPolicy {
	case nil:
		require.Nil(k.t, input.Policy)
	default:
		require.Equal(k.t, *k.expectedKeyPolicy, *input.Policy)
	}

	var (
		privateKey crypto.Signer
		err        error
	)
	switch input.KeySpec {
	case types.KeySpecEccNistP256:
		privateKey = k.testKeys.NewEC256(k.t)
	case types.KeySpecEccNistP384:
		privateKey = k.testKeys.NewEC384(k.t)
	case types.KeySpecRsa2048:
		privateKey = k.testKeys.NewRSA2048(k.t)
	case types.KeySpecRsa4096:
		privateKey = k.testKeys.NewRSA4096(k.t)
	case types.KeySpecMlDsa44:
		privateKey, err = k.keyGenerator.GenerateMLDSAKey(mldsa.MLDSA44())
	case types.KeySpecMlDsa65:
		privateKey, err = k.keyGenerator.GenerateMLDSAKey(mldsa.MLDSA65())
	case types.KeySpecMlDsa87:
		privateKey, err = k.keyGenerator.GenerateMLDSAKey(mldsa.MLDSA87())
	default:
		return nil, fmt.Errorf("unknown key type %q", input.KeySpec)
	}
	if err != nil {
		return nil, err
	}

	pkixData, err := x509.MarshalPKIXPublicKey(privateKey.Public())
	if err != nil {
		return nil, err
	}

	multiRegion := input.MultiRegion != nil && *input.MultiRegion
	keyEntry := &fakeKeyEntry{
		Description:  input.Description,
		CreationDate: aws.Time(time.Unix(0, 0)),
		PublicKey:    pkixData,
		privateKey:   privateKey,
		KeySpec:      input.KeySpec,
		Enabled:      true,
		KeyState:     types.KeyStateEnabled,
		MultiRegion:  multiRegion,
	}
	if multiRegion {
		keyEntry.MultiRegionKeyType = types.MultiRegionKeyTypePrimary
	}

	k.store.SaveKeyEntry(keyEntry)

	return &kms.CreateKeyOutput{
		KeyMetadata: &types.KeyMetadata{
			KeyId:                    keyEntry.KeyID,
			Arn:                      keyEntry.Arn,
			Description:              keyEntry.Description,
			CreationDate:             keyEntry.CreationDate,
			Enabled:                  keyEntry.Enabled,
			KeyState:                 keyEntry.KeyState,
			MultiRegion:              aws.Bool(keyEntry.MultiRegion),
			MultiRegionConfiguration: keyEntry.multiRegionConfiguration(),
		},
	}, nil
}

func (k *kmsClientFake) DescribeKey(_ context.Context, input *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.describeKeyErr != nil {
		return nil, k.describeKeyErr
	}
	if k.describeKeyMalformed {
		return &kms.DescribeKeyOutput{}, nil
	}

	keyEntry, err := k.store.FetchKeyEntry(*input.KeyId)
	if err != nil {
		return nil, &types.NotFoundException{Message: aws.String(err.Error())}
	}

	return &kms.DescribeKeyOutput{
		KeyMetadata: &types.KeyMetadata{
			KeyId:                    keyEntry.KeyID,
			Arn:                      keyEntry.Arn,
			KeySpec:                  keyEntry.KeySpec,
			Enabled:                  keyEntry.Enabled,
			KeyState:                 keyEntry.KeyState,
			Description:              keyEntry.Description,
			CreationDate:             keyEntry.CreationDate,
			MultiRegion:              aws.Bool(keyEntry.MultiRegion),
			MultiRegionConfiguration: keyEntry.multiRegionConfiguration(),
		},
	}, nil
}

func (k *kmsClientFake) GetPublicKey(_ context.Context, input *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.getPublicKeyErr != nil {
		return nil, k.getPublicKeyErr
	}
	if k.getPublicKeyMalformed {
		return &kms.GetPublicKeyOutput{}, nil
	}

	keyEntry, err := k.store.FetchKeyEntry(*input.KeyId)
	if err != nil {
		return nil, err
	}

	return &kms.GetPublicKeyOutput{
		KeyId:     keyEntry.KeyID,
		PublicKey: keyEntry.PublicKey,
	}, nil
}

func (k *kmsClientFake) ListAliases(_ context.Context, input *kms.ListAliasesInput, _ ...func(*kms.Options)) (*kms.ListAliasesOutput, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.listAliasesErr != nil {
		return nil, k.listAliasesErr
	}

	if input.KeyId != nil {
		keyEntry, err := k.store.FetchKeyEntry(*input.KeyId)
		switch {
		case err != nil:
			return nil, err
		case keyEntry.AliasName != nil:
			aliasesResp := []types.AliasListEntry{{
				AliasName:       keyEntry.AliasName,
				AliasArn:        aws.String(aliasArnFromAliasName(*keyEntry.AliasName)),
				TargetKeyId:     keyEntry.KeyID,
				LastUpdatedDate: keyEntry.AliasLastUpdatedDate,
			}}
			return &kms.ListAliasesOutput{Aliases: aliasesResp}, nil
		default:
			return &kms.ListAliasesOutput{Aliases: []types.AliasListEntry{}}, nil
		}
	}

	var aliasesResp []types.AliasListEntry
	for _, alias := range k.store.ListAliases() {
		aliasesResp = append(aliasesResp, types.AliasListEntry{
			AliasName:       alias.AliasName,
			AliasArn:        aws.String(aliasArnFromAliasName(*alias.AliasName)),
			TargetKeyId:     alias.KeyEntry.KeyID,
			LastUpdatedDate: alias.KeyEntry.AliasLastUpdatedDate,
		})
	}

	return &kms.ListAliasesOutput{Aliases: aliasesResp}, nil
}

func (k *kmsClientFake) ScheduleKeyDeletion(ctx context.Context, input *kms.ScheduleKeyDeletionInput, _ ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if k.scheduleKeyDeletionErr != nil {
		return nil, k.scheduleKeyDeletionErr
	}

	k.scheduleKeyDeletionCalls = append(k.scheduleKeyDeletionCalls, *input.KeyId)
	entry, err := k.store.FetchKeyEntry(*input.KeyId)
	if err != nil {
		return nil, &types.NotFoundException{}
	}
	switch entry.KeyState {
	case types.KeyStateCreating, types.KeyStatePendingDeletion, types.KeyStatePendingReplicaDeletion:
		return nil, &types.KMSInvalidStateException{}
	}
	k.store.DeleteKeyEntry(*input.KeyId)

	return &kms.ScheduleKeyDeletionOutput{}, nil
}

func (k *kmsClientFake) Sign(_ context.Context, input *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	if k.signErr != nil {
		return nil, k.signErr
	}

	// The plugin is expected to always send a digest, or, for ML-DSA, an
	// externally computed message representative (μ).
	switch {
	case input.SigningAlgorithm == types.SigningAlgorithmSpecMlDsaShake256 && input.MessageType != types.MessageTypeExternalMu:
		return nil, status.Error(codes.InvalidArgument, "plugin should be signing over an external mu for ML-DSA")
	case input.SigningAlgorithm != types.SigningAlgorithmSpecMlDsaShake256 && input.MessageType != types.MessageTypeDigest:
		return nil, status.Error(codes.InvalidArgument, "plugin should be signing over a digest")
	}

	entry, err := k.store.FetchKeyEntry(*input.KeyId)
	if err != nil {
		return nil, err
	}

	signRSA := func(opts crypto.SignerOpts) ([]byte, error) {
		if _, ok := entry.privateKey.(*rsa.PrivateKey); !ok {
			return nil, status.Errorf(codes.InvalidArgument, "invalid signing algorithm %q for RSA key", input.SigningAlgorithm)
		}
		return entry.privateKey.Sign(rand.Reader, input.Message, opts)
	}
	signECDSA := func(opts crypto.SignerOpts) ([]byte, error) {
		if _, ok := entry.privateKey.(*ecdsa.PrivateKey); !ok {
			return nil, status.Errorf(codes.InvalidArgument, "invalid signing algorithm %q for ECDSA key", input.SigningAlgorithm)
		}
		return entry.privateKey.Sign(rand.Reader, input.Message, opts)
	}

	signMLDSA := func() ([]byte, error) {
		if _, ok := entry.privateKey.(*mldsa.PrivateKey); !ok {
			return nil, status.Errorf(codes.InvalidArgument, "invalid signing algorithm %q for ML-DSA key", input.SigningAlgorithm)
		}
		if len(input.Message) != crypto.MLDSAMu.Size() {
			return nil, status.Errorf(codes.InvalidArgument, "external mu must be %d bytes, got %d", crypto.MLDSAMu.Size(), len(input.Message))
		}
		return entry.privateKey.Sign(rand.Reader, input.Message, crypto.MLDSAMu)
	}

	var signature []byte
	switch input.SigningAlgorithm {
	case types.SigningAlgorithmSpecMlDsaShake256:
		signature, err = signMLDSA()
	case types.SigningAlgorithmSpecRsassaPssSha256:
		signature, err = signRSA(&rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash})
	case types.SigningAlgorithmSpecRsassaPssSha384:
		signature, err = signRSA(&rsa.PSSOptions{Hash: crypto.SHA384, SaltLength: rsa.PSSSaltLengthEqualsHash})
	case types.SigningAlgorithmSpecRsassaPssSha512:
		signature, err = signRSA(&rsa.PSSOptions{Hash: crypto.SHA512, SaltLength: rsa.PSSSaltLengthEqualsHash})
	case types.SigningAlgorithmSpecRsassaPkcs1V15Sha256:
		signature, err = signRSA(crypto.SHA256)
	case types.SigningAlgorithmSpecRsassaPkcs1V15Sha384:
		signature, err = signRSA(crypto.SHA384)
	case types.SigningAlgorithmSpecRsassaPkcs1V15Sha512:
		signature, err = signRSA(crypto.SHA512)
	case types.SigningAlgorithmSpecEcdsaSha256:
		signature, err = signECDSA(crypto.SHA256)
	case types.SigningAlgorithmSpecEcdsaSha384:
		signature, err = signECDSA(crypto.SHA384)
	case types.SigningAlgorithmSpecEcdsaSha512:
		signature, err = signECDSA(crypto.SHA512)
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported signing algorithm: %s", input.SigningAlgorithm)
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "unable to sign digest: %v", err)
	}

	return &kms.SignOutput{Signature: signature}, nil
}

func (k *kmsClientFake) CreateAlias(_ context.Context, input *kms.CreateAliasInput, _ ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.createAliasErr != nil {
		if k.createAliasAppliedOnErr {
			if err := k.store.SaveAlias(*input.TargetKeyId, *input.AliasName); err != nil {
				return nil, err
			}
		}
		return nil, k.createAliasErr
	}

	if !k.validAliasName.MatchString(*input.AliasName) {
		return nil, fmt.Errorf("unsupported KMS alias name: %v", *input.AliasName)
	}

	err := k.store.SaveAlias(*input.TargetKeyId, *input.AliasName)
	if err != nil {
		return nil, err
	}

	return &kms.CreateAliasOutput{}, nil
}

func (k *kmsClientFake) UpdateAlias(_ context.Context, input *kms.UpdateAliasInput, _ ...func(*kms.Options)) (*kms.UpdateAliasOutput, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.updateAliasErr != nil {
		return nil, k.updateAliasErr
	}

	err := k.store.SaveAlias(*input.TargetKeyId, *input.AliasName)
	if err != nil {
		return nil, err
	}

	return &kms.UpdateAliasOutput{}, nil
}

func (k *kmsClientFake) ListKeys(context.Context, *kms.ListKeysInput, ...func(*kms.Options)) (*kms.ListKeysOutput, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.listKeysErr != nil {
		return nil, k.listKeysErr
	}

	var keysResp []types.KeyListEntry
	for _, keyEntry := range k.store.ListKeyEntries() {
		keysResp = append(keysResp, types.KeyListEntry{
			KeyArn: keyEntry.Arn,
			KeyId:  keyEntry.KeyID,
		})
	}

	return &kms.ListKeysOutput{Keys: keysResp}, nil
}

func (k *kmsClientFake) DeleteAlias(_ context.Context, params *kms.DeleteAliasInput, _ ...func(*kms.Options)) (*kms.DeleteAliasOutput, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.deleteAliasErr != nil {
		return nil, k.deleteAliasErr
	}

	k.store.DeleteAlias(*params.AliasName)
	return nil, nil
}

func (k *kmsClientFake) setEntries(entries []fakeKeyEntry) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if entries == nil {
		return
	}
	for _, e := range entries {
		if e.KeyState == "" {
			if e.Enabled {
				e.KeyState = types.KeyStateEnabled
			} else {
				e.KeyState = types.KeyStateDisabled
			}
		}
		if e.MultiRegion && e.MultiRegionKeyType == "" {
			e.MultiRegionKeyType = types.MultiRegionKeyTypePrimary
		}
		if e.KeyID != nil {
			newEntry := e
			k.store.SaveKeyEntry(&newEntry)
		}
		if e.AliasName != nil {
			err := k.store.SaveAlias(*e.KeyID, *e.AliasName)
			if err != nil {
				k.t.Error(err)
			}
		}
	}
}

func (k *kmsClientFake) setCreateKeyErr(fakeError string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if fakeError != "" {
		k.createKeyErr = errors.New(fakeError)
	}
}
func (k *kmsClientFake) setDescribeKeyErr(fakeError string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if fakeError != "" {
		k.describeKeyErr = errors.New(fakeError)
	}
}

func (k *kmsClientFake) setDescribeKeyMalformed(malformed bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.describeKeyMalformed = malformed
}

func (k *kmsClientFake) setgetPublicKeyErr(fakeError string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if fakeError != "" {
		k.getPublicKeyErr = errors.New(fakeError)
	}
}

func (k *kmsClientFake) setListAliasesErr(fakeError string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if fakeError != "" {
		k.listAliasesErr = errors.New(fakeError)
	}
}

func (k *kmsClientFake) setCreateAliasesErr(fakeError string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if fakeError != "" {
		k.createAliasErr = errors.New(fakeError)
	}
}

func (k *kmsClientFake) setUpdateAliasErr(fakeError string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if fakeError != "" {
		k.updateAliasErr = errors.New(fakeError)
	}
}

func (k *kmsClientFake) setScheduleKeyDeletionErr(fakeError error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.scheduleKeyDeletionErr = fakeError
}

func (k *kmsClientFake) setSignDataErr(fakeError string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if fakeError != "" {
		k.signErr = errors.New(fakeError)
	}
}

func (k *kmsClientFake) setListKeysErr(fakeError string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if fakeError != "" {
		k.listKeysErr = errors.New(fakeError)
	}
}

func (k *kmsClientFake) setDeleteAliasErr(fakeError string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if fakeError != "" {
		k.deleteAliasErr = errors.New(fakeError)
	}
}

func (k *kmsClientFake) TagResource(_ context.Context, input *kms.TagResourceInput, _ ...func(*kms.Options)) (*kms.TagResourceOutput, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.tagResourceErr != nil {
		return nil, k.tagResourceErr
	}
	call := *input
	k.tagResourceCalls = append(k.tagResourceCalls, call)
	return &kms.TagResourceOutput{}, nil
}

// ReplicateKey models AWS replication: the replica is a distinct key resource
// in another region that shares the primary's key id and key material. It is
// created in the peer fake standing in for that region.
func (k *kmsClientFake) ReplicateKey(_ context.Context, input *kms.ReplicateKeyInput, _ ...func(*kms.Options)) (*kms.ReplicateKeyOutput, error) {
	k.mu.Lock()
	k.replicateKeyCalls = append(k.replicateKeyCalls, *input)
	replicateKeyErr := k.replicateKeyErr
	replicateKeyState := k.replicateKeyState
	peer := k.peers[*input.ReplicaRegion]
	k.mu.Unlock()

	if replicateKeyErr != nil {
		return nil, replicateKeyErr
	}
	if peer == nil {
		return nil, fmt.Errorf("no fake KMS client registered for replica region %q", *input.ReplicaRegion)
	}

	primary, err := k.store.FetchKeyEntry(*input.KeyId)
	if err != nil {
		return nil, err
	}

	// Related multi-Region keys share a key id, so a second replication into
	// the same region is a conflict rather than a second key.
	if existing, err := peer.store.FetchKeyEntry(*primary.KeyID); err == nil && existing != nil {
		return nil, &types.AlreadyExistsException{}
	}

	replica := &fakeKeyEntry{
		KeyID:              primary.KeyID,
		Description:        input.Description,
		CreationDate:       primary.CreationDate,
		PublicKey:          primary.PublicKey,
		privateKey:         primary.privateKey,
		KeySpec:            primary.KeySpec,
		Enabled:            replicateKeyState == types.KeyStateEnabled,
		KeyState:           replicateKeyState,
		MultiRegion:        true,
		MultiRegionKeyType: types.MultiRegionKeyTypeReplica,
	}
	peer.store.SaveKeyEntry(replica)

	return &kms.ReplicateKeyOutput{
		ReplicaKeyMetadata: &types.KeyMetadata{
			KeyId:                    replica.KeyID,
			Arn:                      replica.Arn,
			KeySpec:                  replica.KeySpec,
			Enabled:                  replica.Enabled,
			KeyState:                 replica.KeyState,
			MultiRegion:              aws.Bool(true),
			MultiRegionConfiguration: replica.multiRegionConfiguration(),
		},
	}, nil
}

func (k *kmsClientFake) setReplicateKeyErr(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.replicateKeyErr = err
}

func (k *kmsClientFake) setReplicateKeyState(state types.KeyState) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.replicateKeyState = state
}

func (k *kmsClientFake) setKeyState(keyID string, state types.KeyState) {
	require.NoError(k.t, k.store.SetKeyState(keyID, state))
}

// setPeer registers the fake standing in for KMS in the given replica region.
func (k *kmsClientFake) setPeer(region string, peer *kmsClientFake) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.peers == nil {
		k.peers = make(map[string]*kmsClientFake)
	}
	k.peers[region] = peer
}

func (k *kmsClientFake) setTagResourceErr(fakeError string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if fakeError != "" {
		k.tagResourceErr = errors.New(fakeError)
	}
}

const (
	fakeKeyArnPrefix   = "arn:aws:kms:region:1234:key/"
	fakeAliasArnPrefix = "arn:aws:kms:region:1234:"
)

type fakeStore struct {
	keyEntries map[string]*fakeKeyEntry // don't user ara for key
	aliases    map[string]fakeAlias     // don't user ara for key
	mu         sync.RWMutex
	nextID     int
	clk        *clock.Mock
}

func newFakeStore(c *clock.Mock) fakeStore {
	return fakeStore{
		keyEntries: make(map[string]*fakeKeyEntry),
		aliases:    make(map[string]fakeAlias),
		clk:        c,
	}
}

type fakeKeyEntry struct {
	KeyID                *string
	Arn                  *string
	Description          *string
	CreationDate         *time.Time
	AliasName            *string // Only one alias per key. "Real" KMS supports many aliases per key
	AliasLastUpdatedDate *time.Time
	PublicKey            []byte
	privateKey           crypto.Signer
	Enabled              bool
	KeyState             types.KeyState
	KeySpec              types.KeySpec
	MultiRegion          bool
	MultiRegionKeyType   types.MultiRegionKeyType
}

func (e *fakeKeyEntry) multiRegionConfiguration() *types.MultiRegionConfiguration {
	if !e.MultiRegion {
		return nil
	}
	return &types.MultiRegionConfiguration{MultiRegionKeyType: e.MultiRegionKeyType}
}

type fakeAlias struct {
	AliasName *string
	AliasArn  *string
	KeyEntry  *fakeKeyEntry
}

func (fs *fakeStore) SaveKeyEntry(input *fakeKeyEntry) {
	if input.KeyID == nil {
		input.KeyID = aws.String(strconv.Itoa(fs.nextID))
		fs.nextID++
	}
	input.Arn = aws.String(arnFromKeyID(*input.KeyID))

	fs.mu.Lock()
	defer fs.mu.Unlock()

	fs.keyEntries[*input.KeyID] = input
}

func (fs *fakeStore) DeleteKeyEntry(keyID string) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	delete(fs.keyEntries, keyID)
	delete(fs.keyEntries, keyIDFromArn(keyID))

	for k, v := range fs.aliases {
		if *v.KeyEntry.KeyID == keyID || *v.KeyEntry.Arn == keyID {
			delete(fs.aliases, k)
		}
	}
}

func (fs *fakeStore) SetKeyState(keyID string, state types.KeyState) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	keyEntry, ok := fs.keyEntries[keyID]
	if !ok {
		keyEntry, ok = fs.keyEntries[keyIDFromArn(keyID)]
	}
	if !ok {
		return fmt.Errorf("no such key %q", keyID)
	}
	keyEntry.KeyState = state
	keyEntry.Enabled = state == types.KeyStateEnabled
	return nil
}

func (fs *fakeStore) SaveAlias(targetKeyID, aliasName string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	keyEntry, err := fs.fetchKeyEntry(targetKeyID)
	if err != nil {
		return err
	}

	keyEntry.AliasName = &aliasName
	keyEntry.AliasLastUpdatedDate = aws.Time(fs.clk.Now())

	fs.aliases[aliasName] = fakeAlias{
		AliasName: aws.String(aliasName),
		AliasArn:  aws.String(aliasArnFromAliasName(aliasName)),
		KeyEntry:  keyEntry,
	}

	return nil
}

func (fs *fakeStore) DeleteAlias(aliasName string) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	delete(fs.aliases, aliasName)
}

func (fs *fakeStore) ListKeyEntries() []fakeKeyEntry {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	var keyEntries []fakeKeyEntry
	for _, v := range fs.keyEntries {
		keyEntries = append(keyEntries, *v)
	}
	return keyEntries
}

func (fs *fakeStore) ListAliases() []fakeAlias {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	var aliases []fakeAlias
	for _, v := range fs.aliases {
		aliases = append(aliases, fakeAlias{
			AliasName: v.AliasName,
			AliasArn:  v.AliasArn,
			KeyEntry: &fakeKeyEntry{
				KeyID:                v.KeyEntry.KeyID,
				Arn:                  v.KeyEntry.Arn,
				Description:          v.KeyEntry.Description,
				CreationDate:         v.KeyEntry.CreationDate,
				AliasName:            v.KeyEntry.AliasName,
				AliasLastUpdatedDate: v.KeyEntry.AliasLastUpdatedDate,
				PublicKey:            v.KeyEntry.PublicKey,
				privateKey:           v.KeyEntry.privateKey,
				Enabled:              v.KeyEntry.Enabled,
				KeyState:             v.KeyEntry.KeyState,
				KeySpec:              v.KeyEntry.KeySpec,
				MultiRegion:          v.KeyEntry.MultiRegion,
				MultiRegionKeyType:   v.KeyEntry.MultiRegionKeyType,
			},
		})
	}
	return aliases
}

func (fs *fakeStore) FetchKeyEntry(id string) (*fakeKeyEntry, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return fs.fetchKeyEntry(id)
}

func (fs *fakeStore) fetchKeyEntry(id string) (*fakeKeyEntry, error) {
	keyEntry, ok := fs.keyEntries[id]
	if ok {
		return keyEntry, nil
	}

	keyEntry, ok = fs.keyEntries[keyIDFromArn(id)]
	if ok {
		return keyEntry, nil
	}

	aliasEntry, ok := fs.aliases[id]
	if ok {
		return aliasEntry.KeyEntry, nil
	}

	aliasEntry, ok = fs.aliases[aliasNameFromArn(id)]
	if ok {
		return aliasEntry.KeyEntry, nil
	}

	return &fakeKeyEntry{}, fmt.Errorf("no such key %q", id)
}

func aliasArnFromAliasName(aliasName string) string {
	return fakeAliasArnPrefix + aliasName
}

func aliasNameFromArn(arn string) string {
	return strings.TrimPrefix(arn, fakeAliasArnPrefix)
}

func arnFromKeyID(keyID string) string {
	return fakeKeyArnPrefix + keyID
}

func keyIDFromArn(arn string) string {
	return strings.TrimPrefix(arn, fakeKeyArnPrefix)
}
