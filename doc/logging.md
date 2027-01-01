# Logging

SPIRE Server and Agent emit structured logs in text or JSON format. Use `log_level`, `log_format`, and `log_file` in the [server](spire_server.md#server-configuration-file) or [agent](spire_agent.md#agent-configuration-file) configuration to control their verbosity, format, and destination.

## Audit logging

SPIRE Server can be configured to emit audit logs through the [audit_log_enabled](spire_server.md#server-configuration-file) configuration. Audit logs are sent to the same output as regular logs.

When audit logging is enabled, [audit_log_exclude_agent_sync](spire_server.md#server-configuration-file) can omit successful `GetBundle`, `GetFederatedBundle`, `GetAuthorizedEntries`, and `SyncAuthorizedEntries` RPC audit records regardless of caller identity. Error audit records are retained.

### Fields

Each entry contains fields related with the provided request to each endpoint. It also contains audit log specific fields that provide additional information.

| Key            | Description                                                                                                                                        | Values           |
|----------------|----------------------------------------------------------------------------------------------------------------------------------------------------|------------------|
| type           | Constant value that is used to identify that the current entry is an audit log.                                                                    | audit            |
| request_id     | A uuid that identifies the current call. It is useful for batch operations that can emit multiple audit logs, one per each operation that is done. |                  |
| status         | Indicates if the call was successful or not.                                                                                                       | [error, success] |
| status_code    | In case of an error, contains the gRPC status code.                                                                                                |                  |
| status_message | In case of an error, contains the error returned to the caller.                                                                                    |                  |

The following fields are provided to identify the caller.

#### Endpoints listening on UDS

> **_NOTE:_**  In order to enable audit log in Kubernetes for calls done on UDS endpoints, `hostPID: true` is required in the SPIRE Server node.

| Key         | Description              |
|-------------|--------------------------|
| caller_uid  | Caller user ID.          |
| caller_gid  | Caller group ID.         |
| caller_path | Caller binary file path. |

#### Endpoints listening on TLS ports

| Key         | Description                                                                   |
|-------------|-------------------------------------------------------------------------------|
| caller_addr | Caller IP address.                                                            |
| caller_id   | SPIFFE ID extracted from the X.509 certificate presented by the caller.       |

## Alert markers

Some log records include fields identifying conditions that may require operator action. These markers make the records easier to find and route in log monitoring systems:

| Field | Meaning |
| --- | --- |
| `alert` | Set to `true` on records marked for operator attention. |
| `alert_type` | Identifies the category of the condition. |
| `alert_condition` | Names the specific condition within the category. Only set on some alert types, such as `agent_identity`, `ca` and `federation`. |

Filter on `alert=true` to find marked records, and use `alert_type` to distinguish the conditions you want to monitor. The fields are present in both text and JSON output, and normal `log_level` filtering applies.

The following alert types are currently emitted:

| Alert type | Component | Meaning |
| --- | --- | --- |
| `agent_identity` | Agent | A condition affecting the agent's own identity. The `alert_condition` field names which one; see [agent identity conditions](#agent-identity-conditions). |
| `ca` | Server | The server keeps failing to rotate its X509 CA, JWT key or WIT key, and the repeated failures have made the CA rotator health check unhealthy. The record carries `alert_condition=rotation_failed` and includes `failures`, the number of failed rotations since the last fully successful rotation. Earlier failures are logged without the alert fields. |
| `deprecated_config` | Server and Agent | A deprecated configuration setting or behavior is in use. See [upgrade guidance](upgrading.md#configuration-and-behavior-compatibility). |
| `deprecated_service` | Server and Agent | A plugin implements a deprecated service interface. See [plugin interface compatibility](upgrading.md#interface-compatibility). |
| `federation` | Server | A problem with federation with another trust domain. The `alert_condition` field names which one; see [federation conditions](#federation-conditions). |
| `shortened_lifetime` | Server | Requested credential lifetimes may be shortened, or CA rotation is constrained by usable certificate lifetimes. See [CA and SVID lifetimes](spire_server.md#ca-and-svid-lifetimes). |
| `synchronize` | Agent | The agent has failed to synchronize with the server for at least the maximum sync retry interval (the `max_interval` of [`sync_retry_backoff`](spire_agent.md#sync-retry-backoff)). The record includes `last_sync`, the time of the last successful synchronization. Single failures within that interval are logged without the alert fields. |

### Agent identity conditions

Records with `alert_type=agent_identity` carry one of these `alert_condition` values:

| Alert condition | Meaning |
| --- | --- |
| `svid_expired` | The agent SVID expired and the agent couldn't renew it or re-attest. The agent stops. If the server rejected the renewal with a ban or a re-attest request, the record is `agent_banned` or `reattestation_failed` instead. |
| `agent_banned` | The server reports the agent as banned. The agent removes its SVID and shuts down. |
| `reattestation_required` | The server asked the agent to re-attest while the agent was starting up. The agent removes its SVID and shuts down without attempting re-attestation. |
| `reattestation_failed` | The server asked the running agent to re-attest and re-attestation failed. The agent removes its SVID and shuts down. |
| `rebootstrap` | The agent's trust bundle and the server have disagreed for longer than `rebootstrap_delay`, so the agent is rebootstrapping its trust bundle on its own, as allowed by `rebootstrap_mode`. No action is needed unless this repeats. |

### Federation conditions

Records with `alert_type=federation` carry one of these `alert_condition` values:

| Alert condition | Meaning |
| --- | --- |
| `bundle_publish_failed` | The server has failed to publish its trust bundle (either fetching it from the datastore or publishing it through a `BundlePublisher` plugin) for at least five minutes since the first failure of the current streak. When a previous publish succeeded, the record includes `last_publish`, the time of the last successful publish. Earlier failures within that window are logged without the alert fields. |
| `bundle_refresh_overdue` | The server failed to refresh a federated trust bundle from its bundle endpoint, and no refresh has succeeded for at least the bundle's refresh hint (four polling attempts, or five minutes when the bundle has none). The record includes `trust_domain` and `last_refresh`, the time of the last successful refresh or of when polling started. Failures within that window are logged without the alert fields. |
