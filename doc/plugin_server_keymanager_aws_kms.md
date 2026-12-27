# Server plugin: KeyManager "aws_kms"

The `aws_kms` key manager plugin leverages the AWS Key Management Service (KMS) to create, maintain and rotate key pairs (as [Customer Master Keys](https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html#master_keys), or CMKs), and sign SVIDs as needed, with the private key never leaving KMS.

## Configuration

The plugin accepts the following configuration options:

| Key                              | Type    | Required                                    | Description                                                                                                               | Default                                                 |
|----------------------------------|---------|---------------------------------------------|---------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------|
| access_key_id                    | string  | see [AWS KMS Access](#aws-kms-access)       | The Access Key Id used to authenticate to KMS                                                                             | Value of the AWS_ACCESS_KEY_ID environment variable     |
| secret_access_key                | string  | see [AWS KMS Access](#aws-kms-access)       | The Secret Access Key used to authenticate to KMS                                                                         | Value of the AWS_SECRET_ACCESS_KEY environment variable |
| region                           | string  | yes                                         | The region where the keys will be stored                                                                                  |                                                         |
| key_identifier_file              | string  | Required if key_identifier_value is not set | A file path location where information about generated keys will be persisted                                             |                                                         |
| key_identifier_value             | string  | Required if key_identifier_file is not set  | A static identifier for the SPIRE server instance (used instead of `key_identifier_file`)                                 |                                                         |
| key_policy_file                  | string  | no                                          | A file path location to a custom key policy in JSON format                                                                | ""                                                      |
| enable_tag_based_key_discovery   | boolean | no                                          | Enable tag-based key discovery (recommended). See [Tag-based Key Discovery](#tag-based-key-discovery).                    | false                                                   |
| replica_regions                  | list    | no                                          | Create multi-Region keys and replicate them into these regions. See [Multi-Region Keys](#multi-region-keys).              | []                                                      |

### Server Instance Identification

The plugin needs a way to identify the specific server instance where it's
running. For that, either the `key_identifier_file` or `key_identifier_value`
setting must be used. Setting a _Key Identifier File_ instructs the plugin to
manage the identifier of the server automatically, storing the server ID in the
specified file. This method should be appropriate for most situations.
If a _Key Identifier File_ is configured and the file is not found during server
startup, the file is recreated with a new auto-generated server ID.
Consequently, if the file is lost, the plugin will not be able to identify keys
that it has previously managed and will recreate new keys on demand.

If you need more control over the identifier that's used for the server, the
`key_identifier_value` setting can be used to specify a
static identifier for the server instance. This setting is appropriate in situations
where a key identifier file can't be persisted.

### Tag-based Key Discovery

> **Recommended.** Enable with `enable_tag_based_key_discovery = true`.

When tag-based key discovery is enabled, the plugin uses the [AWS Resource Groups Tagging API](https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/overview.html) to efficiently find only the KMS keys managed by this plugin instance. Keys are identified using the following SPIRE-specific tags applied at creation time:

| Tag key             | Description                                                                    |
|---------------------|--------------------------------------------------------------------------------|
| `spire-server-td`   | The trust domain of the SPIRE server                                           |
| `spire-server-id`   | The server instance identifier                                                 |
| `spire-active`      | Set to `true` for actively managed keys                                        |
| `spire-key-id`      | The SPIRE key identifier                                                       |
| `spire-last-update` | Unix timestamp of the last update (set at creation and refreshed periodically) |

The plugin stamps `spire-last-update` when a key is created (and when migrating an existing key) and periodically refreshes it on all active keys. Any key whose `spire-last-update` timestamp is older than two weeks is considered stale, marked inactive (`spire-active=false`), and its associated KMS key is scheduled for deletion.

**Migration from alias-based discovery:** When enabling tag-based discovery on a server that previously used alias-based discovery, the plugin automatically detects existing untagged keys during startup and applies SPIRE tags to them. No manual migration steps are required.

This mode requires the `tag:GetResources` permission (from the Resource Groups Tagging API). See [AWS KMS Access](#aws-kms-access) for the full permission list.

#### Configuration consistency in HA deployments

The `enable_tag_based_key_discovery` setting should be configured consistently across all SPIRE servers in the same trust domain. As with alias-based discovery, each server periodically refreshes a liveness signal on the keys it manages, and any server will reclaim keys in its trust domain whose signal has not been refreshed for two weeks (this is how keys belonging to a permanently-removed server are cleaned up).

The two discovery modes use independent liveness signals: alias-based discovery refreshes the alias `LastUpdatedDate`, while tag-based discovery refreshes the `spire-last-update` tag. A server only refreshes the signal for its currently configured mode. This has an implication for rollbacks:

- Migrating forward (alias-based to tag-based) across the fleet is safe: keys are tagged automatically on startup and refreshed from then on.
- Rolling back from tag-based to alias-based on part of the fleet while other servers remain tag-based is only safe within the two-week window. A rolled-back server keeps its aliases fresh but stops refreshing `spire-last-update`, so after two weeks the still tag-based servers will treat its in-use keys as abandoned and schedule them for deletion. To roll back safely, change the setting across all servers in the trust domain within that window.

### Alias-based Key Discovery

> **Note:** Alias-based key discovery will be deprecated in a future version and removed in a later one. Enable `enable_tag_based_key_discovery` to migrate.

By default, the plugin uses alias-based key discovery. The plugin assigns [aliases](https://docs.aws.amazon.com/kms/latest/developerguide/kms-alias.html) to the Customer Master Keys that it manages. Aliases have the following form: `alias/SPIRE_SERVER/{TRUST_DOMAIN}/{SERVER_ID}/{KEY_ID}`. In `{TRUST_DOMAIN}`, the plugin replaces each `.` in the trust domain name with `_`, so `example.org` appears as `example_org`. If you restrict `kms:CreateAlias`, `kms:UpdateAlias` or `kms:DeleteAlias` to certain alias names in IAM, match this form. The `{KEY_ID}` in the alias name is encoded to use a [character set accepted by KMS](https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateAlias.html#API_CreateAlias_RequestSyntax).

The plugin attempts to detect and prune stale aliases. To facilitate stale alias detection, the plugin actively updates the `LastUpdatedDate` field on all aliases every 6 hours. The plugin periodically scans aliases. Any alias encountered with a `LastUpdatedDate` older than two weeks is removed, along with its associated key.

The plugin also attempts to detect and prune stale keys. All keys managed by the plugin are assigned a `Description` of the form `SPIRE_SERVER_KEY/{TRUST_DOMAIN}/{KEY_ID}`, with `{TRUST_DOMAIN}` written as in the alias and `{KEY_ID}` left unencoded. The plugin periodically scans the keys. Any key with a `Description` matching the proper form, that is both unassociated with any alias and has a `CreationDate` older than 48 hours, is removed.

### Key tagging

The plugin supports tagging of KMS keys with user-defined tags using the `key_tags` configuration option. These tags are specified as key-value pairs and are applied to all KMS keys created by the plugin.

When using key tagging, you must add the `kms:TagResource` permission to the IAM policy. Key creation will fail without this permission.

**Tag constraints**

- Tag keys must be 1-128 characters long
- Tag values can be 0-256 characters long
- Maximum of 50 tags (AWS KMS limit)
- Tag keys and values must use valid characters: letters, numbers, spaces, and the following special characters: `+ - = . _ : / @`
- Tag keys cannot start with `aws:` (reserved by AWS)
- Tag keys cannot start with `spire-` (reserved for SPIRE-managed tags)

**Tag validation**
The plugin validates all user-defined tags during configuration. If any tag violates AWS KMS tagging constraints, the plugin will fail to configure and report a detailed error message indicating the specific validation failure.

**Tag lifecycle**
When the `key_tags` configuration block is updated, newly-created primary keys
use the new configuration, but existing primary keys are not updated. Current
replicas in `replica_regions` are reconciled during configuration, so the plugin
applies the configured tag values to them again; tags that were removed from
the configuration are not removed from existing replicas.

### Multi-Region Keys

Set `replica_regions` to create new keys as AWS
[multi-Region primary keys](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html).
The plugin replicates those keys to each listed region. Each replica shares the
primary's key ID and key material and can produce interchangeable signatures.
AWS treats a key's description, policy, aliases, and tags as regional properties,
so the plugin sets them on each replica.

The plugin creates and retries replicas in the background. Each region has its
own queue, which keeps the latest request for each SPIRE key ID. Key generation
and replication to healthy regions continue during a regional outage. At startup
and reconfiguration the plugin also queues existing multi-Region primary keys,
including when a replica region is added. A replica inherited during failover
can sign locally. Replication to the original region uses the new primary keys
created by the active server during subsequent rotations.

The active server refreshes the alias and, with tag-based discovery, the
`spire-last-update` tag in each configured region every six hours. If you remove
a region from the configuration, those resources stop being refreshed and can
be reclaimed as stale by another server in that region in the same trust domain.

AWS initially creates a replica in the `Creating` state, during which KMS allows
its alias to be assigned even though the key cannot sign. The plugin waits for
the replica to become `Enabled` before moving the alias. When a key is rotated,
the replica that the destination alias actually displaced is deleted only after
the alias has been repointed, so the alias never targets a key that is pending
deletion. When tag and alias discovery disagree about a multi-Region
key, SPIRE uses the key pointed to by the destination alias.

#### Limitations

This supports promote-then-start disaster recovery with a **cold standby**.

- **Run only one server in a primary/standby pair at a time.** Both use the
  same `key_identifier_value` to discover the same keys and CA journal.
  SPIRE depends on the operator to stop the active server before starting its
  standby.
- **Make the datastore writable in the destination region before starting the
  standby.** The standby needs the current CA journal.
- **Replication is best effort.** SPIRE can activate a CA before its key reaches
  the standby. If the active key is missing when the standby starts, it can start
  with a new CA. For a server without an UpstreamAuthority, this means a new
  root CA. Check the relevant replica keys and watch the active server logs for
  sustained replication failures before a planned switch.
- **A key's multi-Region property is set at creation.** Existing single-Region
  keys are replaced by multi-Region keys as their SPIRE slots rotate. Until then,
  the replica regions can have partial key coverage.
- **Key policy changes are not synchronized after creation.** The plugin supplies
  the policy configured by `key_policy_file`, or its generated default policy,
  when it creates each replica. However, AWS still treats each replica policy as
  independent, so an out-of-band policy change must be applied in every region.
- **Cost and quota scale with the number of regions**, since each rotation
  creates a key in the primary region and one in every replica region.

### AWS KMS Access

Access to AWS KMS can be given by either setting the `access_key_id` and `secret_access_key`, or by ensuring that the plugin runs on an EC2 instance with a given IAM role that has a specific set of permissions.

The IAM role must have an attached policy with the following permissions:

- `kms:CreateAlias`
- `kms:CreateKey`
- `kms:DescribeKey`
- `kms:GetPublicKey`
- `kms:ListAliases`
- `kms:ScheduleKeyDeletion`
- `kms:Sign`
- `kms:UpdateAlias`
- `kms:DeleteAlias`

The following additional permissions are required depending on the configuration:

| Permission                    | Required when                                                               |
|-------------------------------|-----------------------------------------------------------------------------|
| `kms:ListKeys`                | Using alias-based key discovery (current default)                           |
| `kms:TagResource`             | Using tag-based key discovery or `key_tags`                                 |
| `tag:GetResources`            | Using tag-based key discovery (`enable_tag_based_key_discovery = true`)     |
| `iam:CreateServiceLinkedRole` | Creating multi-Region keys (`replica_regions` is configured)                |
| `kms:ReplicateKey`            | Replicating keys (`replica_regions`); on the primary key, in its key policy |

`tag:GetResources` belongs to the Resource Groups Tagging API, not to KMS. It is an identity-based permission and must be granted in the IAM identity's policy. It cannot be granted through the KMS key policy (including the default policy generated by the plugin).

When `replica_regions` is configured, the identity also needs permissions in each replica region, because the plugin creates and maintains resources there directly: `kms:CreateKey` (which `ReplicateKey` requires in the destination region), `kms:CreateAlias`, `kms:UpdateAlias`, `kms:DescribeKey`, and `kms:ScheduleKeyDeletion` to remove replicas displaced by rotation. Add `kms:TagResource` there as well when tag-based discovery or `key_tags` is in use.

`iam:CreateServiceLinkedRole` is likewise an identity-based permission and cannot be granted through a key policy. AWS KMS requires it from any principal creating a multi-Region primary key, so that it can create the `AWSServiceRoleForKeyManagementServiceMultiRegionKeys` role used to synchronize shared properties between related keys. Without it, `CreateKey` fails when `replica_regions` is configured.

### Key policy

The plugin can generate keys using a default key policy, or it can load and use a user defined policy.

#### Default key policy

The default key policy relies on the SPIRE Server's assumed role. Therefore, it is mandatory
for SPIRE server to assume a role in order to use the default policy.

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "Allow full access to the SPIRE Server role",
            "Effect": "Allow",
            "Principal": {
                "AWS": "arn:aws:iam::111122223333:role/example-assumed-role-name"
            },
            "Action": "kms:*",
            "Resource": "*"
        },
        {
             "Sid": "Allow KMS console to display the key and policy",
             "Effect": "Allow",
             "Principal": {
                 "AWS": "arn:aws:iam::111122223333:root"
             },
             "Action": [
                 "kms:Describe*",
                 "kms:List*",
                 "kms:Get*"
             ],
             "Resource": "*"
        }
    ]
}
```

- The first statement of the policy gives the current SPIRE server assumed role full access to the CMK.
- The second statement allows the keys and policy to be displayed in the KMS console.

#### Custom key policy

It is also possible for the user to define a custom key policy. If the configurable `key_policy_file`
is set, the plugin uses the policy defined in the file instead of the default policy.

## Sample Plugin Configuration

### Basic configuration

```hcl
KeyManager "aws_kms" {
    plugin_data {
        region = "us-east-2"
        key_identifier_file = "./key_metadata"
    }
}
```

### Configuration with tag-based key discovery (recommended)

```hcl
KeyManager "aws_kms" {
    plugin_data {
        region = "us-east-2"
        key_identifier_file = "./key_metadata"
        enable_tag_based_key_discovery = true
    }
}
```

### Configuration with tags

```hcl
KeyManager "aws_kms" {
    plugin_data {
        region = "us-east-2"
        key_identifier_file = "./key_metadata"
        enable_tag_based_key_discovery = true
        key_tags = {
            Environment = "production"
            Team        = "security"
            Component   = "spire"
        }
    }
}
```

### Multi-Region primary and cold standby

Both servers use the same trust domain, discovery mode, and key identifier.
Each server lists the other region so keys generated after a failover replicate
back to the original region.

Primary in `us-east-1`:

```hcl
KeyManager "aws_kms" {
    plugin_data {
        region                         = "us-east-1"
        key_identifier_value           = "upstream-root"
        enable_tag_based_key_discovery = true
        replica_regions                = ["us-west-2"]
    }
}
```

Cold standby in `us-west-2`:

```hcl
KeyManager "aws_kms" {
    plugin_data {
        region                         = "us-west-2"
        key_identifier_value           = "upstream-root"
        enable_tag_based_key_discovery = true
        replica_regions                = ["us-east-1"]
    }
}
```

To fail over, ensure that the original server is stopped, promote the datastore
in the standby region, then start the standby server. Before a planned
failback, verify that the original region has enabled copies of the current
keys, including any generated since failover, and a current copy of the
datastore. Stop the active server, make the datastore writable in the original
region, then start the original server. Verify the trust bundle and signing
after either transition.

## Supported Key Types and TTL

The plugin supports all the key types supported by SPIRE: `rsa-2048`, `rsa-4096`, `ec-p256`, `ec-p384`, `ml-dsa-44`, `ml-dsa-65`, and `ml-dsa-87`.
