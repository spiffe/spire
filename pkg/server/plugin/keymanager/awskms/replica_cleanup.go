package awskms

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

const replicaCleanupPrefix = "alias/SPIRE_SERVER_REPLICA_CLEANUP/"

func replicaCleanupSlot(aliasName string) string {
	// Leave room for the key ID within KMS's 256-character alias limit.
	return fmt.Sprintf("%s%x", replicaCleanupPrefix, sha256.Sum256([]byte(aliasName)))
}

func recordReplicaCleanup(ctx context.Context, client kmsClient, aliasName, displacedArn string) error {
	keyID, ok := parseKeyIDFromArn(displacedArn)
	if !ok {
		return fmt.Errorf("unable to determine displaced replica key ID from %q", displacedArn)
	}

	cleanupAlias := replicaCleanupSlot(aliasName) + "/" + keyID
	_, err := client.CreateAlias(ctx, &kms.CreateAliasInput{
		AliasName:   aws.String(cleanupAlias),
		TargetKeyId: aws.String(displacedArn),
	})
	var alreadyExists *types.AlreadyExistsException
	var invalidState *types.KMSInvalidStateException
	switch {
	case err == nil:
		return nil
	case errors.As(err, &alreadyExists):
		targetArn, exists, describeErr := replicaAliasTarget(ctx, client, cleanupAlias)
		if describeErr != nil {
			return describeErr
		}
		if exists && targetArn == displacedArn {
			return nil
		}
	case errors.As(err, &invalidState):
		resp, describeErr := client.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(displacedArn)})
		if describeErr == nil && resp != nil && resp.KeyMetadata != nil && isPendingDeletion(resp.KeyMetadata.KeyState) {
			return nil
		}
	}

	return fmt.Errorf("recording replica cleanup for %q: %w", displacedArn, err)
}

func isPendingDeletion(state types.KeyState) bool {
	return state == types.KeyStatePendingDeletion || state == types.KeyStatePendingReplicaDeletion
}

func (p *Plugin) finishReplicaCleanup(ctx context.Context, client kmsClient, region, keyArn, keyID, cleanupAlias string) error {
	if err := p.deleteSupersededReplica(ctx, keyArn, keyID, region, client); err != nil {
		return err
	}

	_, err := client.DeleteAlias(ctx, &kms.DeleteAliasInput{AliasName: aws.String(cleanupAlias)})
	var notFound *types.NotFoundException
	if err != nil && !errors.As(err, &notFound) {
		return fmt.Errorf("deleting replica cleanup alias %q: %w", cleanupAlias, err)
	}
	return nil
}

func (p *Plugin) replicaCleanupTask(ctx context.Context, client kmsClient, region, serverAliasPrefix string) {
	refresh := p.hooks.clk.Ticker(refreshAliasesFrequency)
	defer refresh.Stop()

	p.reconcileReplicaCleanup(ctx, client, region, serverAliasPrefix)
	for {
		select {
		case <-ctx.Done():
			return
		case <-refresh.C:
			p.reconcileReplicaCleanup(ctx, client, region, serverAliasPrefix)
		}
	}
}

func (p *Plugin) reconcileReplicaCleanup(ctx context.Context, client kmsClient, region, serverAliasPrefix string) {
	log := p.log.With(replicaTag, region)
	paginator := kms.NewListAliasesPaginator(client, &kms.ListAliasesInput{Limit: aws.Int32(100)})
	currentAliases := make(map[string]types.AliasListEntry)
	var pending []types.AliasListEntry
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		switch {
		case err != nil:
			log.Error("Failed to list aliases for replica cleanup", reasonTag, err)
			return
		case page == nil:
			log.Error("Malformed list aliases response for replica cleanup")
			return
		}

		for _, alias := range page.Aliases {
			name := aws.ToString(alias.AliasName)
			switch {
			case strings.HasPrefix(name, serverAliasPrefix):
				currentAliases[replicaCleanupSlot(name)] = alias
			case strings.HasPrefix(name, replicaCleanupPrefix):
				pending = append(pending, alias)
			}
		}
	}

	for _, alias := range pending {
		cleanupAlias := aws.ToString(alias.AliasName)
		keyID := aws.ToString(alias.TargetKeyId)
		activeAlias, owned := currentAliases[path.Dir(cleanupAlias)]
		listedTarget := aws.ToString(activeAlias.TargetKeyId)
		if !owned || keyID == "" || path.Base(cleanupAlias) != keyID || listedTarget == "" || listedTarget == keyID {
			continue
		}

		activeAliasName := aws.ToString(activeAlias.AliasName)
		currentArn, exists, err := replicaAliasTarget(ctx, client, activeAliasName)
		if err != nil {
			log.Error("Failed to look up live alias for replica cleanup", aliasNameTag, activeAliasName, reasonTag, err)
			continue
		}
		arnPrefix, currentKeyID, valid := strings.Cut(currentArn, ":key/")
		if !exists || !valid || currentKeyID != listedTarget {
			continue
		}

		if err := p.finishReplicaCleanup(ctx, client, region, arnPrefix+":key/"+keyID, keyID, cleanupAlias); err != nil {
			log.Error("Failed to resume replica cleanup", aliasNameTag, cleanupAlias, reasonTag, err)
		}
	}
}
