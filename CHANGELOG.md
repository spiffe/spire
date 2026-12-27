# Changelog

## [1.17.0] - 2026-12-21

### Added

- `replica_regions` option in the `aws_kms` KeyManager plugin to create multi-Region keys and replicate them into other regions, for disaster recovery with a cold standby server (#7262)
- `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87` key types in the `aws_kms` KeyManager plugin (#7530)
- Support for the `wit_svid_ttl` field of registration entries in the Entry API, which was previously rejected as not supported, and a `-witSVIDTTL` flag in the `spire-server entry create` and `spire-server entry update` commands to set it. It sets the TTL of the WIT-SVIDs issued for the entry (#7538)
- `-keyType` flag in the `spire-server x509 mint` command to choose the key type of the minted X509-SVID (#7541)
- `enable_spiffe_bundle_endpoint` option in the OIDC Discovery Provider to serve the trust bundle in the SPIFFE bundle format at `/spiffe/bundle`, so that it can be used as a federation bundle endpoint (#7508)
- Workload connection tracking based on the pidfd of the socket peer, used by the agent on Linux kernels that support `SO_PEERPIDFD`. It detects workload exit without relying on the PID, which could be reused by another process (#7499)
- `allow_pidfd_uid_gid_mismatch` agent option to skip the workload peer UID/GID check on connections that are tracked with a pidfd, as needed by gVisor workloads, along with documentation for attesting gVisor workloads (#7499, #7533)
- Experimental `api_server.cache.rest_mapper_refresh_interval` option in the `k8s` workload attestor to control how often Kubernetes API discovery is refreshed for cached object-reference lookups (#7424)
- `ca` alert type on the server log records emitted when CA, JWT key or WIT key rotation keeps failing (#7509)
- `federation` alert type on the server log records emitted when the refresh of a federated bundle is overdue (#7487)

### Changed

- The default ECDSA key type is now `ec-p384` instead of `ec-p256`. This applies to the `ca_key_type` and `jwt_key_type` server options, the experimental `wit_key_type` server option, the `agent_svid_key_type` and `workload_x509_svid_key_type` agent options, and the `spire-server x509 mint` and `spire-server wit mint` commands, the latter now defaulting to the `ES384` signing algorithm. Deployments that do not set these options start using P-384 keys as keys are rotated, and can keep the previous behavior by setting them to `ec-p256`. JWT-SVIDs and WITs are then signed with `ES384`, and setting `jwt_key_type` or `wit_key_type` to `ec-p256` keeps `ES256` (#7507)
- The agent no longer caches an X509-SVID whose SPIFFE ID does not match the registration entry it was requested for, which could happen when the signing server had not yet synced an entry update (#7493)
- Updated Go to 1.27.5 (#7523)

### Fixed

- The agent now reports the status returned by the server, instead of `EOF`, when an entry sync is rejected (#7546)
- The `aws_kms` KeyManager plugin now deletes the KMS key it created when it fails to finish generating it, instead of leaving it behind (#7492)
- The `docker` and `k8s` workload attestors no longer fail with `multiple container IDs found` when the workload has cgroup entries without a container ID (#7447)
- The `sshpop` node attestor now skips comments and blank lines in the `cert_authorities_path` file instead of failing to load it (#7524)
- `prune_attested_nodes_expired_for` and the `-expiredFor` flag of `spire-server agent purge` now reject negative durations, which selected agents whose SVID had not expired yet (#7527)
- `spire-agent api watch` now prints the hint of each X509-SVID (#7534)
- The Prometheus telemetry sink now accepts an unbracketed IPv6 address as its `host` (#7526)
- Health checks no longer log spurious failures while the server or agent is shutting down (#7427)
- The OIDC Discovery Provider now reports why an invalid `jwks_uri` was rejected (#7516)
- The `x509pop` node attestor documentation now refers to the `spiffe_prefix` option by its real name, instead of `svid_prefix` (#7514)

## [1.16.1] - 2026-12-12

### Added

- `k8s_clustertrustbundle` BundlePublisher plugin to publish the X.509 authorities of the trust bundle in a Kubernetes ClusterTrustBundle (#7411)
- Experimental `sql_v2` DataStore plugin, a GORM v2 implementation of the `sql` datastore that uses the same database schema (#7350, #7385, #7420, #7457, #7472, #7473)
- Experimental support for YAML configuration files in SPIRE Server and SPIRE Agent (#7421)
- `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87` key types for `ca_key_type`, `jwt_key_type` and `workload_x509_svid_key_type`, supported by the `disk` and `memory` KeyManager plugins (#7436)
- `agent_svid_key_type` agent option to configure the key type of the agent X.509-SVID (#7503)
- `rsa-4096` key type for the `workload_x509_svid_key_type` agent option (#7505)
- `windows:service_name` selector and `enable_service_discovery` option in the `windows` workload attestor to attest workloads running as Windows services (#7204, #7451)
- `partitions` option in the `aws_iid` node attestor to attest nodes from more than one AWS partition, and support for web identity credentials (#7388)
- `hash_algorithm` option in the `x509pop` node attestor to use SHA-384 in the challenge (#7403)
- `oidc_jwks` bundle format in the `aws_s3`, `gcp_cloudstorage`, `azure_blob` and `k8s_configmap` BundlePublisher plugins to publish an OIDC-compatible JWKS (#7376)
- `public_key_paths` option in the sigstore configuration of the `k8s` and `docker` workload attestors to verify key-based signatures (#7369)
- Verification of sigstore bundles stored as OCI 1.1 referrers in the `k8s` and `docker` workload attestors, along with a `trusted_root_path` option (#7394)
- Warnings, marked with the `shortened_lifetime` alert type, when requested SVID TTLs or CA lifetimes exceed what the signing authority can support (#7382, #7386)
- `agent_identity` alert type on the agent log records emitted when the agent loses its identity (#7417)
- `synchronize` alert type on the agent log records emitted when synchronization with the server keeps failing (#7495)

### Changed

- The server now verifies CSR signatures before issuing or renewing agent X.509-SVIDs (#7415)
- Bundle endpoint and `trust_bundle_url` responses larger than 4 MiB are now rejected (#7383)
- The Broker API periodically re-attests the workload reference of open X.509-SVID subscriptions, configurable with the `reattest_interval` and `reattest_jitter` options (#7368)
- The agent no longer renews or keeps cached X.509-SVIDs of entries that have X.509-SVID prefetch disabled and no subscribers (#7409, #7467)
- `FetchJWTBundles` and `ValidateJWTSVID` in the Workload API now react only to entry and bundle updates, instead of every workload update (#7333)
- The `azure_msi` node attestor accepts `subscription_id` with the default credential, so the server can run where IMDS is not available (#7433)
- The `tpm_devid` node attestor creates the attestation key under an ECC storage parent, reducing attestation time on discrete TPMs (#7329)
- Updated Go to 1.27.4 (#7412)

### Fixed

- The server no longer prepares a new CA on every restart when the upstream authority derives the subject key ID with a different hash than SPIRE (#7462)
- The agent Delegated Identity API no longer keeps streaming the bundles of removed federated trust domains (#7477)
- Renewing a JWT-SVID no longer evicts an unrelated entry when the agent JWT-SVID cache is at capacity (#7475)
- The agent no longer gets stuck when the API version of a Kubernetes resource referenced through the Broker API changes (#7422)
- The Broker API now honors the requested SPIFFE ID when fetching JWT-SVIDs (#7387)
- Broker API calls now emit connection metrics instead of logging an `unrecognized service for connection metrics` error (#7434)
- Federated bundle fetches are now canceled when the federation relationship is removed or the server shuts down, and time out after 5 minutes (#7448)
- Federated bundles that have not changed are no longer rewritten on every refresh, and `spire-server bundle show` now displays their sequence number (#7364)
- `ListAgents` and `CountAgents` now reject an unparsable `by_expires_before` filter instead of returning every agent (#7459)
- `spire-server entry update` now honors `false` values for the `-disableX509SVIDPrefetch` and `-jwtSVIDIncludeJTI` flags (#7402)
- `spire-server x509 mint`, `jwt mint` and `wit mint` no longer warn that the lifetime was capped when it was not (#7441)
- The server no longer fails to start when `file_sync_interval` is omitted from `serving_cert_file` in the `https_web` bundle endpoint profile (#7438)
- Invalid `ready_path` and `live_path` health check values now produce a configuration error instead of a panic (#7443)
- `spire-server validate` now reports invalid authentication configuration in the `vault` UpstreamAuthority and `hashicorp_vault` KeyManager plugins (#7445)
- Data race in the keys handler of the OIDC Discovery Provider (#7469)
- The bundle endpoint and the OIDC Discovery Provider now set the `Allow` header on 405 responses (#7380, #7405)

## [1.16.0] - 2026-11-05

### Added

- Experimental WIT-SVID support, enabled with the `enable_wit_svids` server and agent options, including Workload API methods, a `spire-agent api fetch wit` CLI command, an agent-side WIT-SVID cache, per-entry and default (`default_wit_svid_ttl`) WIT-SVID TTLs, and publishing of WIT signing keys through the `spire` UpstreamAuthority plugin (#7243, #7244, #7273, #7282, #7302, #7306, #7354)
- `kmip` KeyManager plugin for storing keys in KMIP-compliant servers (#7235)
- Microsoft Entra ID authentication for Azure PostgreSQL and MySQL in the `sql` datastore (#7279)
- In-process log file rotation via the `log_file_rotation` agent and server option (#7229)
- Support for triggering a log file reopen on Windows, and external tools can now move or delete the log file on Windows (#7248, #7269)
- Experimental `use_xds` agent option to resolve the SPIRE server via xDS (#7256)
- Experimental `server_load_balancing_config` agent option to configure the load balancing policy used for connections to the server (#7241)
- Experimental agent options to configure the sync retry backoff (`sync_retry_backoff`), `rpc_timeout` and `max_bundle_workers` (#7093, #7286)
- `bootstrap_bundle_path` option on `federates_with` to bootstrap `https_spiffe` federation trust from a file (#7260)
- `serving_cert_source` section in the OIDC Discovery Provider, including a `workload_api` variant that serves HTTPS using an X509-SVID from the Workload API (#7285)
- `audit_log_exclude_agent_sync` server option to omit successful bundle and authorized-entry read audit records (#7328)
- `group_template` and `allowed_groups` options in the `x509pop` node attestor to produce group selectors (#7002)
- `extension_oids` option in the `x509pop` node attestor to expose certificate extensions as selectors (#7327)
- Subject attribute selectors by OID in the `tpm_devid` node attestor (#7312)
- Optional `verify_client_ip` in the `sshpop` and `http_challenge` node attestors (#7191, #7240)
- `trust_bundle_path` option in the `azure_imds` node attestor for additional root CAs (#7143)
- `exclude_completed_pods` option in the `k8s` workload attestor to drop completed pods from the kubelet cache (#7177)
- CA rotation horizon metrics (#7325)

### Changed

- The `cache_manager`/`expiring_svids` and `cache_manager`/`outdated_svids` samples now carry an `svid_type` label (`X509` or `WIT`), so counts are reported per SVID type
- Agent SPIFFE IDs must now reside under `/spire/agent`; attestations producing other IDs fail unless the experimental configuration `allow_nonconforming_agent_ids` is set (#7314)
  > :rotating_light: **_This is a potentially breaking change for users of external plugins and custom `agent_path_template` values_** :rotating_light:
- Rootless Podman workload attestation now requires the `use_rootless_podman` option in the `docker` workload attestor (#7293)
  > :rotating_light: **_This is a potentially breaking change, make sure to enable it if you use rootless podman_** :rotating_light:
- Removed the mountinfo fallback from the container locator used by the `docker` and `k8s` workload attestors, as it could be forged (#7288)
- The `k8s` workload attestor broker configuration now applies sensible defaults, so brokers no longer need to be specified twice (#7187)
- The `k8s_psat` node attestor now rejects attestations when the fetched pod UID does not match the token's pod UID (#7117)
- The Broker API no longer serves JWT-SVIDs for admin or downstream entries (#7259)
- The agent retries `NewJWTSVID` with backoff on transient errors (#7169)
- The `cache_manager`/`expiring_svids` and `cache_manager`/`outdated_svids` samples now carry an `svid_type` label (`X509` or `WIT`), so counts are reported per SVID type (#7244)
- DNS names are case-folded before IDNA validation (#7255)
- Reduced database load for entry writes, attested node cache rebuilds and agent authorization (#7182, #7218, #7304)
- Reduced memory usage when fetching kubelet pod lists (#7320)
- The `ca_journals` table in the `sql` datastore gains a `journal_id` column, reserved for future use; deployments with `disable_migration` set should plan for this schema migration (#7290)
- Fulcio roots are now loaded through sigstore-go TUF APIs, honoring `TUF_ROOT` and `SIGSTORE_NO_CACHE` (#7263)
- Updated Go to 1.27.3 (#7252, #7267, #7346, #7353)

### Deprecated

- Notifier plugins, in favor of BundlePublisher plugins (#7222)
- `acme` and `serving_cert_file` sections in the OIDC Discovery Provider, in favor of `serving_cert_source` (#7285)

### Removed

- `use_sync_authorized_entries` agent option (#7221)

### Fixed

- Cached SVIDs are invalidated when their registration entry changes substantially, preventing workloads from receiving SVIDs issued for a different entry (#7310)
- LRU cache subscribers now match on complete selector sets (#7257)
- `aws_secretsmanager` and `gcp_secretmanager` SVIDStore plugins now handle federated bundles with multiple or no roots (#7309)
- The server keeps processing bundle updates after a single failure (#7319)
- Bundle subscribers are notified when a bundle is removed (#7331)
- The OIDC Discovery Provider now allows CORS (#7224)
- The rotator failure count is reset after a successful rotation (#7254)
- `log_file` is no longer opened when validating configuration (#7247)
- The agent and server no longer exit as crashed on gRPC context canceled errors during startup (#7274)
- No more spurious warning on profiling server shutdown (#7211)
- Pagination tokens larger than 32 bits are now accepted by the datastore (#7201)
- The server CA now honors upstream X.509 chain expiry during rotation (#7303)
- The agent no longer panics during workload attestation when sigstore verification meets a signature that has a Rekor entry but no Rekor bundle (#7363)
- A nested server using the `spire` UpstreamAuthority plugin no longer exits when the upstream server is unreachable after a restart, and instead retries the local bundle subscription with backoff (#7359)

## [1.15.5] - 2026-10-20

### Security

- Bump golang version to 1.26.10 which includes a fix for CVE-2026-111943

## [1.15.4] - 2026-10-15

### Added

- Support for configuring TLS policies to be applied to TLS listeners. (#7167)

### Security

- Fixed an issue where the server, when PROXY protocol support is enabled, accepted PROXY protocol headers carrying non-TCP source addresses (e.g. UDP or Unix socket addresses). Headers from trusted proxies may now only replace the connection's source address with a TCP address. Thank you Eviatar Gerzi for reporting this issue.
- Fixed a crash in the agent's SDS v3 API when a client sent a `DiscoveryRequest` whose node user agent build version had no `Version` field set. Thank you Eviatar Gerzi for reporting this issue.

### Changed

- Updated the Go toolchain to 1.26.9.
- Updated `golang.org/x/crypto` to v0.58.0, `golang.org/x/net` to v0.61.0, `google.golang.org/grpc` to v1.84.0, and other dependencies reported by `govulncheck`.

## [1.15.3] - 2026-08-21

### Added

- Slurm workload attestor (#7160)
- `azure_blob` BundlePublisher plugin for publishing the trust bundle to Azure Blob Storage (#7030)
- `trust_bundle_spiffe_workload_api` agent configuration option to fetch the initial trust bundle from a Workload API endpoint, simplifying nested agent deployments (#7148)
- `disable_workload_api` and `disable_sds_api` agent options to disable the Workload API and SDS APIs on the public endpoint (#7122)
- `disable_kubelet_client` option for the `k8s` workload attestor (#7142)
- `use_pod_uid_for_agent_id` option in the `k8s_psat` node attestor to derive agent IDs from pod UIDs instead of node UIDs (#7123)
- Opt-in `enable_namespace_labels` option in the `k8s` workload attestor, producing `ns-label` selectors from namespace labels (#7094)
- `account_list_file` option in the `aws_iid` node attestor to source the `verify_organization` account list from a file instead of the AWS Organizations API (#7092)
- `debug getinfo` command in the `spire-server` and `spire-agent` CLIs to access the Debug APIs (#7133)
- Incremental WIT-SVID work, including support for building WIT-SVIDs in the `svid.v1` API client and marshalling support for WIT-SVID keys (#7132, #7134)

### Changed

- The Broker API endpoint is now included in health checks when enabled (#7141)
- Improved coordination of kubelet pod list fetching in the `k8s` workload attestor, reducing attestation latency and redundant kubelet requests (#7085)
- The `gcp_kms` Key Manager plugin no longer requires `key_identifier_value` to be 36 characters long (#7140)
- The agent now warns when the `memory` Key Manager is used with a node attestor that does not support re-attestation (#7139)
- Reworded the OIDC Discovery Provider `allow_insecure_scheme` warning to describe the actual safety condition instead of implying development-only use (#7165)
- Updated AWS CA certificates in the `aws_iid` node attestor (#7138)
- Updated Go to 1.26.6 (#7188, #7212)

### Fixed

- The events-based cache now fetches events ordered by ID, preventing spurious skipped-event tracking and unnecessary event lookups at startup (#7189)
- Agent telemetry sinks now start before node attestation, so metrics are served while the agent is still attesting (#7166)
- The agent and server no longer log a crash message and exit with a non-zero status when shut down during startup (#7154)
- The `hashicorp_vault` Key Manager plugin no longer triggers unrecognized parameter warnings in Vault and OpenBao audit logs (#7150)
- The example Grafana dashboard no longer includes empty query targets that caused panel query errors (#7178)

## [1.15.2] - 2026-07-09

### Added

- Support for configuring JTI claim inclusion in JWT-SVIDs at entry level (#6514)
- Experimental per-caller rate limiting for the agent Workload API and Envoy SDS (#6724)
- TLS support for the Prometheus metrics endpoint using a SPIRE SVID, with an optional SPIFFE ID allowlist (#6812)
- Optional verification of client certificate IPs in the `x509pop` node attestor (#6911)
- SPIFFE Broker endpoint, API, and documentation (#6915, #7112)
- `disable_group_name_selectors` option for the Windows workload attestor (#6957)
- `log_selectors` configuration item for the agent (#6981)
- Support for two additional PQC curves (#6999)
- Tag-based key discovery support in the `aws_kms` Key Manager plugin (#7006)
- Logger service for `spire-agent` (#7017)
- Configurable batch size for pruning attested nodes (#7100)

### Security

- Migrated `github.com/docker/docker` dependencies to their `github.com/moby/moby` equivalents to resolve CVEs (#7078)

### Changed

- Deprecation warnings now use dedicated log markers, making them easier to detect in logs (#6908)
- The OIDC Discovery Provider now warns when `allow_insecure_scheme` is enabled (#6970)
- The post-quantum cryptography policy is now applied to the bundle endpoint and Prometheus server (#6995)
- Attested nodes are now fetched in bulk, reducing database load in large deployments (#7022)
- Agent health check loopback calls no longer emit RPC metrics, reducing metrics noise (#6929)
- Pod and container IDs are now preferably determined from the cgroup file (#7060)
- Optimized the MySQL list entries query to reduce database CPU usage under load (#7113)
- Added AWS CA certificates for new regions to the `aws_iid` node attestor (#6879)
- Documented `URISanSelectors` for the agent SPIFFE ID template (#6872)
- Datastore configuration documentation updates (#7023)

### Fixed

- `azure_imds` node attestation for standalone VMs (#6807)
- `azure_imds` plugin signature validation (#6960)
- The auto-created join-token alias entry is now cascade-deleted when its attested node is deleted, evicted, or pruned (#6946)
- The CA journal now survives transient datastore save failures, preserving CA continuity (#6964)
- The delegated API no longer serves JWT-SVIDs for admin or downstream entries (#6972)
- The event cache now keeps previous first/last event information when reloading (#6994)
- The structured logger is now used for rebootstrap messages, and typos were fixed (#7000)
- The `spire` upstream authority plugin now validates a missing Workload API endpoint (#7008)
- The `gcp_kms` plugin no longer intermittently fails to retrieve a newly created public key (#6924)
- Tolerate `mountinfo` lines with an empty mount source (#7044)
- The agent now treats failure of all attestation plugins as an overall failure and returns `Unavailable` (#7045)
- Fixed the `http_challenge` agent name validation regex (#7066)
- Corrected TTL logging in the delegated identity X.509-SVID subscriber (#7071)
- `spire-agent` now attempts to enable `SE_DEBUG_PRIVILEGE` at startup on Windows (#7073)
- Data races in the built-in BundlePublisher plugins on dynamic reconfiguration (#7082)

## [1.15.1] - 2026-05-28

### Security

- Fixed an issue in the `azure_imds` server node attestor plugin where attested document validation anchored the first certificate in the PKCS7 certificate bag to the trusted Azure roots, while the signature was verified against a separate signer certificate resolved from the PKCS7 SignerInfo. An attacker could place a legitimate Azure metadata certificate in the bag alongside content signed by an unrelated certificate and have a forged attested document accepted, impersonating an arbitrary virtual machine during node attestation. Thank you Carlo Teubner for reporting this issue.

### Changed

- Updated `golang.org/x/net` to v0.55.0 and `golang.org/x/crypto` to v0.52.0.

## [1.15.0] - 2026-05-19

### Added

- New `account_id` selector for `aws_iid` nodeattestor (#6697)
- TLS support for the prometheus metrics sink (#6718)
- Support for specifying that X509-SVIDs for a registration entry should not be prefetched (#6360)
- The docker workload attestor now supports rootless Podman (#6798)
- PROXY protocol support for rate limiting behind load balancers (#6819)
- Support for the agent to fetch the X509-SVID for SPIFFE attestation mode from the Workload API socket (#6884)
- `iss` claim support for WIT-SVIDs (#6857)
- Instance flag support for `spire-server` and `spire-agent` CLI (#6789)
- Experimental, optional `spiffe_id` node selector to help aliasing individual nodes (#6865)
- HashiCorp Vault Key Manager plugin (#6889)

### Changed

- A metric label was renamed from 'bootstraped' to 'bootstrapped' (#6503)
- Updated cosign to the v3 major release (#6493)
- Authorized entry lookup with events based cache should now be as fast as without the events based cache (#6645)
- `spire-agent api fetch x509` returns bundles in sorted alphabetic order by trust domain (#6784)
- The `k8s_psat` node attestor includes the cluster in the attestation failure logs (#6785)
- Azure sdk libraries have been updated to more recent major versions. (#6494)
- The `sigstore` support in k8s and docker attestors was promoted out of experimental (#6901, #6906)
- The `spire-agent` WorkloadAPI server now specifies a read buffer size which may improve memory usage with large number of connections (#6875)
- Stop wrapping objects in slices when printing (#6655)
  > :rotating_light: **_This is a potentially breaking change if you make use of the JSON output of the CLI_** :rotating_light:
- Documented image selector limitations for k8s workload attestor (#6930)
- `gcp_iit` node attestor will now use service account email from identity token so it no longer depends on `use_instance_metadata` being true (#6869)
- Upgraded Go to 1.26.3 (#6947)
- Various testing, linter errors and improvements (#6891, #6836, #6864, #6788, #6847, #6809, #6830, #6831, #6746, #6777, #6745, #6776, #6782, #6744, #6734, #6756, #6752, #6740, #6738)

### Fixed

- Potential nil panic in the `spire` upstream authority plugin (#6773)
- Nil panic in the `azure_imds` plugin for instances without a Network Security Group attached (#6795)
- `azure_key_vault` key manager plugin now supports Azure Managed HSM (#6751)
- Connections to the agent Debug service would lead to "unrecognized service" errors in logs (#6878)
- An issue in the `aws_kms` plugin which would revert rotated aliases (#6805)

## [1.14.8] - 2026-10-15

### Security

- Fixed a crash in the agent's SDS v3 API when a client sent a `DiscoveryRequest` whose node user agent build version had no `Version` field set. Thank you Eviatar Gerzi for
reporting this issue.

### Changed

- Updated the Go toolchain to 1.26.9 and vulnerable dependencies

## [1.14.7] - 2026-05-28

### Security

- Fixed an issue in the `azure_imds` server node attestor plugin where attested document validation anchored the first certificate in the PKCS7 certificate bag to the trusted Azure roots, while the signature was verified against a separate signer certificate resolved from the PKCS7 SignerInfo. An attacker could place a legitimate Azure metadata certificate in the bag alongside content signed by an unrelated certificate and have a forged attested document accepted, impersonating an arbitrary virtual machine during node attestation. Thank you Carlo Teubner for reporting this issue.

### Changed

- Updated the Go toolchain to 1.26.3.
- Updated `golang.org/x/net` to v0.55.0, `golang.org/x/crypto` to v0.52.0, and `github.com/go-jose/go-jose/v4` to v4.1.4.

## [1.14.6] - 2026-04-27

### Security

- Fixed an issue in the `aws_iid` server node attestor plugin where the RSA-2048 PKCS7 attestation path verified the PKCS7 signature against its embedded content but returned the identity document parsed from a separate, attacker-controlled field of the attestation data. An attacker who controlled any EC2 instance could impersonate any other EC2 instance during node attestation, with all downstream attestation decisions operating on the forged identity. Thank you Tianshuo Han for reporting this issue.
- Fixed a TOCTOU issue in the join token data store path where concurrent attestations using the same token could each succeed because `tx.Delete()` did not report when no row was deleted. The fix uses a read-modify-write transaction with row locking and verifies that exactly one row was deleted. Thank you Tianshuo Han for reporting this issue.

## [1.14.5] - 2026-04-08

### Security

- Upgrade Go to 1.26.2 to address CVE-2026-32282, CVE-2026-32289, CVE-2026-33810, CVE-2026-27144, CVE-2026-27143, CVE-2026-32288, CVE-2026-32283, CVE-2026-27140, CVE-2026-32281

## [1.14.4] - 2026-03-19

### Fixed

- The version that the agent was reporting at startup would get replaced by an empty string every time the agent re-attests or re-news it's SVID (#6763)

## [1.14.3] - 2026-03-18

### Added

- `spire-agent` version is now reported to `spire-server` via the PostStatus API and visible in `GetAgent`/`ListAgents` CLI output (#6542)

### Changed

- The `RequirePQKEM` TLS policy now uses the standardized `X25519MLKEM768` instead of the draft `x25519Kyber768Draft00` (#6703)
- OPA policy evaluation performance improved by ~2x, based on benchmarking, through use of partial evaluation (#6633)

### Fixed

- `ReadOnlyEntry.Clone()` was incorrectly copying the `Admin` boolean into the `Downstream` field when applying an output mask, causing clients of `GetAuthorizedEntries` and `SyncAuthorizedEntries` to receive corrupted authorization metadata. The `Admin` and `Downstream` booleana were not used in `spire-agent` so there was no impact from this (#6636)
- The periodic node cache rebuild was only executing once instead of running continuously at the configured interval (#6661)
- Race condition in the `spire` upstream authority plugin during shutdown that could cause a nil pointer dereference on the bundle client (#6590)
- `aws_iid` attestor AWS request timeout increased from 5s to 20s to prevent intermittent attestation failures in large AWS Organizations (#6558)
- Federated trust bundles are now fetched concurrently, reducing the chance of exceeding the agent sync timeout when there are many federation relationships (#6491)
- JWT-SVID refresh now uses a 1s timeout when a cached SVID already exists, preventing an unresponsive server from blocking delivery of a valid cached SVID (#6454)
- Documentation improvements (#6607, #6608, #6632)

### Security

- Selectors are no longer logged at the agent level to avoid potential leakage of sensitive information (#6732)
- Fixed an issue where TLS session ticket resumption on the server TCP endpoint could bypass SPIFFE certificate chain validation against the current trust bundle. TLS session tickets are now disabled on the server side, ensuring `VerifyPeerCertificate` runs on every connection (#6715)

## [1.14.2] - 2026-03-03

### Security

- Fixed an issue in the `http_challenge` server node attestor plugin which allowed an attacker to make an SSRF attack. The attacker could potentially redirect the server to a domain that they wouldn't normally have access. spire-server would make an unauthenticated GET request to that domain and return the first 64 bytes of the response to the attacker. Thank you, Oleh Konko (@1seal) for reporting this isuse.
- Fixed an issue in the `x509pop` server node attestor plugin which allowed an attacker to make spire-server consume large and disproportionate mounts of CPU time for the node attestation process. Thank you [Jakub Ciolek](https://github.com/jake-ciolek) for reporting this issue.

## [1.14.1] - 2026-01-15

### Changed

- The `uptime_in_ms` gauge metric now uses float64 instead of integer (#6532)
- SPIRE Server on Windows can now accept persistent arguments in the service binPath for automatic startup (#6465)

### Fixed

- Incorrect logic for disposing keys in the `aws_kms` KeyManager plugin (#6525)
- JWT-SVID caching now uses the SPIFFE ID returned by the server to prevent stale cache entries when entry IDs change (#6501)
- Documentation fixes (#6488, #6521)

## [1.14.0] - 2025-12-11

### Added

- New `azure_imds` node attestor plugin for attesting nodes running in Microsoft Azure using the Azure Instance Metadata Service (IMDS) (#6312)
- The AWS KMS key manager plugin now supports key tagging (#6410)
- The JWT-SVID profile on spire server can now be disabled using the `disable_jwt_svids` config (#6272)
- `spire-server validate` now supports validating plugin configuration (#6355)
- Support for ec-p384 curve in the `workload_x509_svid_key_type` configuration option in spire-agent (#6389)
- The docker workload attestor now supports the `docker:image_config_digest` selector (#6391)
- GCP CAs now specify a `certificate_id` in `CreateCertificateRequest` for Enterprise tier compatibility (#6392)
- Dummy implementations for the WIT-SVID profile (#6399)
- GCP cloudsql-proxy can now be used with postgres (#6463)
- The KeyManager directory is now validated to exist and be writeable on agent startup (#6397)

### Changed

- QueryContext is now used for querying the version database version and CTE support (#6461)
- The `k8s` and `docker` workload attestors now ignore cgroup mountinfo with root == / (#6462)
- spire-server now stops fetching all events if a context cancelled error is returned while processing a list of events (#6472)

### Removed

- Removed the deprecated 'retry_rebootstrap' agent config (#6431)
- Removed unused database model, V3AttestedNode (#6381)

### Fixed

- Added k8s_configmap BundlePublisher to documentation (#6437)
- Added tpm_devid to supported Agent plugins documentation (#6449)

## [1.13.4] - 2026-03-03

### Security

- Fixed an issue in the `http_challenge` server node attestor plugin which allowed an attacker to make an SSRF attack. The attacker could potentially redirect the server to a domain that they wouldn't normally have access. spire-server would make an unauthenticated GET request to that domain and return the first 64 bytes of the response to the attacker. Thank you, Oleh Konko (@1seal) for reporting this isuse.
- Fixed an issue in the `x509pop` server node attestor plugin which allowed an attacker to make spire-server consume large and disproportionate mounts of CPU time for the node attestation process. Thank you [Jakub Ciolek](https://github.com/jake-ciolek) for reporting this issue.

## [1.13.3] - 2025-10-23

### Added

- X.509 CA metric with absolute expiration time in addition to TTL-based metric (#6303)
- `spire-agent` configuration to source join tokens from files to support integration with third-party credential providers (#6330)
- Capability to filter on caller path in `spire-server` Rego authorization policies (#6320)

### Changed

- `spire-server` will use the SHA-256 algorithm for X.509-SVID Subject Key Identifiers when the `GODEBUG` environment variable contains `fips140=only` (#6294)
- Attested node entries are now purged at a fixed interval with jitter (#6315)
- `oidc-discovery-provider` now fails to initialize when started with unrecognized arguments (#6297)

### Fixed

- Documentation fixes (#6309, #6323, #6377)

## [1.13.2] - 2025-10-08

### Security

- Upgrade Go to 1.25.2 to address CVE-2025-58187, CVE-2025-61723, CVE-2025-47912, CVE-2025-58185, and CVE-2025-58188 (#6363)

## [1.13.1] - 2025-09-18

### Added

- `aws_iid` NodeAttestor can now verify that nodes belong to specified EKS clusters (#5969)
- The server now supports configuring how long to cache attested node information, reducing node fetch dependency for RPCs (#6176)
- `aws_s3`, `gcp_cloudstorage`, and `k8s_configmap` BundlePublisher plugins now support setting a refresh hint for the published bundle (#6276)

### Changed

- The "Subscribing to cache changes" log message from the DelegatedIdentity agent API is now logged at Debug level (#6255)
- Integration tests now exercise currently supported Postgres versions (#6275)
- Minor documentation improvements (#6280, #6293, #6296)

### Fixed

- `spire-server entry delete` CLI command now properly displays results when no failures are involved (#6176)

### Security

- Fixed agent name length validation in the `http_challenge` NodeAttestor plugin, to prevent issues with web servers that cannot handle very large URLs (#6324)

## [1.13.0] - 2025-08-15

### Added

- Server configurable for periodically purging expired agents (#6152)
- The experimental events-based cache now implements a full cache reload (#6151)
- Support for automatic agent rebootstrap when the server CA goes invalid (#5892)

### Changed

- Default values for `rebootstrapMode` and `rebootstrapDelay` in SPIRE Agent (#6227)
- "No identities issued" error log now includes the attested selectors (#6179)
- Server configuration validation to verify `agent_ttl` compatibility with current `ca_ttl` (#6178)
- Small documentation improvements (#6169)

### Deprecated

- `retry_bootstrap` experimental agent setting (#5906)

### Fixed

- Health checks and metrics initialization when `retry_bootstrap` is enabled (#6164)

### Removed

- The deprecated `use_legacy_downstream_x509_ca_ttl` server configurable (#5703)
- The deprecated `use_rego_v1` server configurable (#6219)

## [1.12.6] - 2025-10-08

### Security

- Upgrade Go to 1.24.8 to address CVE-2025-58187, CVE-2025-61723, CVE-2025-47912, CVE-2025-58185, and CVE-2025-58188 (#6362)

## [1.12.5] - 2025-08-18

### Security

- Upgrade Go to 1.24.6 for [GO-2025-3849](https://pkg.go.dev/vuln/GO-2025-3849) (#6250)

## [1.12.4] - 2025-07-01

### Added

- `k8s_configmap` BundlePublisher plugin (#6105, #6139)
- UpstreamAuthority.SubscribeToLocalBundle RPC to stream updates in the local trust bundle (#6090)
- Integration tests running on ARM64 platform (#6059)
- The OIDC Discovery Provider can now read the trust bundle from a file (#6025)

### Changed

- The "Container id not found" log message in the `k8s` WorkloadAttestor has been lowered to Debug level (#6128)
- Improvements in lookup performance for entries (#6100, #6034)
- Agent no longer pulls the bundle from `trust_bundle_url` if it is not required (#6065)

### Fixed

- The `subject_types_supported` value in the discovery document is now properly populated by the OIDC Discovery Provider (#6126)
- SPIRE Server gRPC servers are now gracefully stopped (#6076)

## [1.12.3] - 2025-06-17

### Security

- Fixed an issue in spire-agent where the WorkloadAPI.ValidateJWTSVID endpoint did not enforce the presence of the exp (expiration) claim in JWT-SVIDs, as required by the SPIFFE specification.
This vulnerability has limited impact: by default, SPIRE does not issue JWT-SVIDs without an expiration claim. Exploitation would require federating with a misconfigured or non-compliant trust domain.
Thanks to Edoardo Geraci for reporting this issue.

## [1.12.2] - 2025-05-19

### Fixed

- Regression where PolicyCredentials set by CredentialComposer plugins were not correctly applied to CA certificates. (#6074)

## [1.12.1] - 2025-05-06

### Added

- Support for Unix sockets in trust bundle URLs (#5932)
- Documentation improvements and additions (#5989, #6012)

### Changed

- `sql_transaction_timeout` replaced by `event_timeout` and value reduced to 15 minutes (#5966)
- Experimental events-based cache performance improvements by batch fetching updated entries (#5970)
- Improved error messages when retrieving CGroups (#6030).

### Fixed

- Corrected invalid `user-agent` value in OIDC Discovery Provider debug logs (#5981).

## [1.12.0] - 2025-03-21

### Added

- Support for any S3 compatible object storage such as MinIO in the `aws_s3` BundlePublisher plugin (#5757)
- Support for Rego V1 in the authorization policy engine (#5769)
- Support for SAN-based selectors in the `x509pop` NodeAttestor plugin (#5775)

### Changed

- Agents now use the SyncAuthorizedEntries API for periodically synchronization of authorized entries by default (#5906)
- Timestamps in logs are now formatted to include nanoseconds (#5798)
- Improved entry lookup performance in NewJWTSVID and BatchNewX509SVID server RPCs (#5819)
- Increased the maximum number of idle database connections to 100 (#5853)
- The maximum idle time per database connection is now set to 30 seconds (#5853)
- Small documentation improvements (#5873, #5876)
- The experimental events-based cache now supports reading events from read-only replicas when data staleness is tolerated, enhancing read performance (#5911)
- The `use_legacy_downstream_x509_ca_ttl` server setting is now set to false by default (#5917)

### Deprecated

- `use_sync_authorized_entries` experimental agent setting (#5906)
- `use_legacy_downstream_x509_ca_ttl` server setting (#5917)

### Removed

- The deprecated `k8s_sat` NodeAttestor plugin (#5703)

### Fixed

- Issue where agents did not receive entry updates when new entries with the same entry ID were created while `use_sync_authorized_entries` was enabled (#5764)

## [1.11.3] - 2025-06-17

### Security

- Fixed an issue in spire-agent where the WorkloadAPI.ValidateJWTSVID endpoint did not enforce the presence of the exp (expiration) claim in JWT-SVIDs, as required by the SPIFFE specification.
This vulnerability has limited impact: by default, SPIRE does not issue JWT-SVIDs without an expiration claim. Exploitation would require federating with a misconfigured or non-compliant trust domain.
Thanks to Edoardo Geraci for reporting this issue.

## [1.11.2] - 2025-02-13

### Added

- `gcp_secretmanager` SVIDStore plugin now supports specifying the regions where secrets are created (#5718)
- Support for expanding environment variables in the OIDC Discovery Provider configuration (#5689)
- Support for optionally enabling `trust_domain` label for all metrics (#5673)
- The JWKS URI returned in the discovery document can now be configured in the OIDC Discovery Provider (#5690)
- A server path prefix can now be specified in the OIDC Discovery Provider (#5690)

### Changed

- Small documentation improvements (#5809, #5720)

### Fixed

- Regression in the hydration of the experimental event-based cache that caused a delay in availability (#5842)
- Do not log an error when the Envoy SDS v3 API connection has been closed cleanly (#5835)
- SVIDStore plugins to properly parse metadata in entry selectors containing ':' characters (#5750)
- Compatibility with deployments that use a server port other than 443 when the `jwt_issuer` configuration is set in the OIDC Discovery Provider (#5690)
- Domain verification is now properly done when setting the `jwt_issuer` configuration in the OIDC Discovery Provider (#5690)

### Security

- Fixed to properly call the CompareObjectHandles function when it's available on Windows systems, as an extra security measure in the peertracker (#5749)

## [1.11.1] - 2024-12-12

### Added

- The Go based text/template engine used in various plugins has been extended to include a set of functions from the SPRIG library (#5593, #5625)
- The JWT-SVID cache in the agent is now configurable (#5633)
- The JWT issuer is now configurable in the OIDC Discovery Provider (#5657)

### Changed

- CA journal now relies on the authority ID instead of the issued time when updating the status of keys (#5622)

### Fixed

- Spelling and grammar fixes (#5571)
- Handling of IPv6 address consistently for the binding address of the server and health checks (#5623)
- Link to Telemetry documentation in the Contributing guide (#5650)
- Handling of registration entries with revision number 0 when the agent syncs entries with the server (#5680)

### Known Issues

- Setting the new `jwt_issuer` configuration property in oidc-discovery-provider is not compatible with deployments that use a server port other than 443 (#5696)
- Domain verification is bypassed when setting the new `jwt_issuer` configuration property in oidc-discovery-provider (#5697)

## [1.11.0] - 2024-10-24

### Added

- Support for forced rotation and revocation (<https://github.com/orgs/spiffe/projects/21>)
- New EJBCA UpstreamAuthority plugin for SPIRE Server (#5378)
- Support for variables in templates contained in the config file (#5576)
- Support for the configuration validation RPC on all built-in plugins (#5303)
- Improved logging when built-in plugins panic (#5476)
- Improved CPU and memory resource usage for concurrent Kubernetes Workload attestation (#5408)
- Documentation additions and improvements (#5589, #5588, #5499, #5433, #5430, #5269)

### Changed

- SPIRE Agent LRU identity cache is now unconditionally enabled. The LRU size can be controlled via the `x509_svid_cache_max_size` configuration option. (#5383, #5531)
- Entry API RPCs return per-entry InvalidArgument status when creating/updating malformed entries (#5506)
- Support for CGroups v2 in K8s and Docker workload attestors is now enabled by default (#5454)

### Removed

- Deprecated -ttl flag from the SPIRE Server `entry create` and `entry update` commands (#5483)
- Official support for MySQL 5.X. While SPIRE may continue to work with this version, no explicit testing will be performed by the project (#5487)

### Fixed

- Missing TrustDomain field passed to x509pop path template (#5577)
- Behavior in the experimental events-based cache causing duplicate entries/agents evaluation in the same cycle (#5509)

## [1.10.4] - 2024-09-12

### Fixed

- Add missing commits to spire-plugin-sdk and spire-api-sdk releases (spiffe/spire-api-sdk#66, spiffe/spire-plugin-sdk#39)

## [1.10.3] - 2024-09-03

### Fixed

- Regression in agent health check, requiring the agent to have an SVID on disk to be healthy (#5459)

## [1.10.2] - 2024-09-03

### Added

- `http_challenge` NodeAttestor plugin (#4909)
- Experimental support for validating container image signatures through Sigstore selectors in the docker Workload Attestor (#5272)
- Metrics for monitoring the event-based cache (#5411)

### Changed

- Delegated Identity API to allow subscription by process ID (#5272)
- Agent Debug endpoint to count SVIDs by type (#5352)
- Agent health check to report an unhealthy status until the Agent SVID is attested (#5298)
- Small documentation improvements (#5393)

### Fixed

- `aws_iid` NodeAttestor to properly handle multiple network interfaces (#5300)
- Server configuration to correctly propagate the `sql_transaction_timeout` setting in the experimental events-based cache (#5345)

## [1.10.1] - 2024-08-01

### Added

- New Grafana dashboard template (#5188)
- `aws_rolesanywhere_trustanchor` BundlePublisher plugin (#5048)

### Changed

- `spire` UpstreamAuthority to optionally use the Preferred TTL on intermediate authorities (#5264)
- Federation endpoint to support custom bundle and certificates for authorization (#5163)
- Small documentation improvements (#5235, #5220)

### Fixed

- Event-based cache to handle events missed at the cache startup (#5289)
- LRU cache to no longer send update notifications to all subscribers (#5281)

## [1.10.0] - 2024-06-24

### Added

- Plugin reconfiguration support using the `plugin_data_file` configurable (#5166)

### Changed

- SPIRE Server and OIDC provider images to use non-root users (#4967, #5227)
- `k8s_psat` NodeAttestor attestor to no longer fail when a cluster is not configured (#5216)
- Agents are required to renew SVIDs through re-attestation when using a supporting Node Attestor (#5204)
- Small documentation improvements (#5181, #5189)
- Evicted agents that support reattestation can now reattest without being restarted (#4991)

### Fixed

- PSAT node attestor to cross-check the audience fields (#5142)
- Events-based cache to handle out of order events (#5071)

### Deprecated

- `x509_svid_cache_max_size` and `disable_lru_cache` in agent configuration (#5150)

### Removed

- The deprecated `disable_reattest_to_renew` agent configurable (#5217)
- The deprecated `key_metadata_file` configurable from the `aws_kms`, `azure_key_vault` and  `gcp_kms` server KeyManagers (#5207)
- The deprecated `use_msi` configurable from the `azure_key_vault` server KeyManager and `azure_msi` NodeAttestor (#5207, #5209)
- The deprecated `exclude_sn_from_ca_subject` server configurable (#5203)
- Agent no longer cleans up deprecated bundle and SVID files (#5205)
- The CA journal file is no longer stored on disk, and existing CA journal files are cleaned up  (#5202)

## [1.9.6] - 2024-05-14

### Added

- Opt-in support for CGroups v2 in K8s and Docker workload attestors (#5076)
- `gcp_cloudstorage` BundlePublisher plugin (#4961)
- The `aws_iid` node attestor can now check if the AWS account ID is part of an AWS Organization (#4838)
- More filtering options to count and show entries and agents (#4714)

### Changed

- Credential composer to not convert timestamp related claims (i.e., exp and iat) to floating point values (#5115)
- FetchJWTBundles now returns an empty collection of keys instead of null (#5031)

### Fixed

- Using expired tokens when connecting to database (#5119)
- Server no longer tries to create JWT authority when X.509 authority fails (#5064)
- Issues in experimental events-based entry cache (#5030, #5037, #5042)

## [1.9.5] - 2024-05-07

### Security

- Updated to Go 1.21.10 to address CVE-2024-24788

## [1.9.4] - 2023-04-05

### Security

- Updated to google.golang.org/grpc v1.62.2 and golang.org/x/net v0.24.0 to address CVE-2023-45288

## [1.9.3] - 2024-04-03

### Security

- Updated to Go 1.21.9 to address CVE-2023-45288
- Limit the preallocation of memory when making paginated requests to the ListEntries and ListAgents RPCs

## [1.9.2] - 2024-03-25

### Added

- Support for AWS IAM-based authentication with AWS RDS backed databases (#4828)
- Support for adjusting the SPIRE Server log level at runtime (#4880)
- New `retry_bootstrap` option to SPIRE Agent to retry failed bootstrapping with SPIRE Server, with a backoff, in lieu of failing the startup process (#4597)
- Improved logging (#4902, #4906)
- Documentation improvements (#4895, #4951, #4907)

## [1.9.1] - 2024-03-05

### Security

- Update Go to v1.21.8 to patch CVE-2024-24783

## [1.9.0] - 2024-02-22

### Added

- `uniqueid` CredentialComposer plugin that adds the x509UniqueIdentifier attribute to workload X509-SVIDs (#4862)
- Agent's Admin API has now a default location defined (#4856)
- Partial selectors from workload attestation are now logged when attestation is interrupted (#4846)
- X509-SVIDs minted by SPIRE can now include wildcards in the DNS names (#4814)

### Changed

- CA journal data is now stored in the datastore, removing the on-disk dependency of the server (#4690)
- `aws_kms`, `azure_key_vault`, and `gcp_kms` KeyManager plugins no longer require storing metadata files on disk (#4700)
- Bundle endpoint refresh hint now defaults to 5 minutes (#4847, #4888)
- Graceful shutdown is now blocked while built-in plugin RPCs drain (#4820)
- Entry cache hydration is now done with paginated requests to the datastore (#4721, #4826)
- Agents renew SVIDs through re-attestation by default when using a supporting Node Attestor (#4791)
- The SPIRE Agent LRU SVID cache is no longer experimental and is enabled by default (#4773)
- Small documentation improvements (#4764, #4787)
- Read-replicas are no longer used when hydrating the experimental events-based entry cache (#4868)
- Workload gRPC connections are now terminated when the peertracker liveness check fails instead of just failing the RPC calls (#4611)

### Fixed

- Missing creation of events in the experimental events-based cache entry when an entry was pruned (#4860)
- Bug in SPIRE Agent LRU SVID cache that caused health checks to fail (#4852)
- Refreshing of selectors of attested agents when using the experimental events-based entry cache (#4803)

### Deprecated

- `k8s_sat` NodeAttestor plugin (#4841)

### Removed

- X509-SVIDs issued by the server no longer have the x509UniqueIdentifier attribute as part of the subject (#4862)

## [1.8.11] - 2024-05-07

### Security

- Updated to Go 1.21.10 to address CVE-2024-24788

## [1.8.10] - 2023-04-05

### Security

- Updated to google.golang.org/grpc v1.62.2 and golang.org/x/net v0.24.0 to address CVE-2023-45288

## [1.8.9] - 2024-04-03

### Security

- Updated to Go 1.21.9 to address CVE-2023-45288
- Limit the preallocation of memory when making paginated requests to the ListEntries and ListAgents RPCs

## [1.8.8] - 2024-03-05

### Security

- Update Go to v1.21.8 to patch CVE-2024-24783

## [1.8.7] - 2023-12-21

### Added

- Agents can now be configured with an availability target, which establishes the minimum amount of time desired to gracefully handle server or agent downtime, influencing how aggressively X509-SVIDs should be rotated (#4599)
- SyncAuthorizedEntries RPC, which allows agents to only sync down changes instead of the entire set of entries. Agents can be configured to use this new RPC through the `use_sync_authorized_entries` experimental setting (#4648)
- Experimental support for an events based entry cache which reduces overhead on the database (#4379, #4411, #4527, #4451, #4562, #4723, #4731)

### Changed

- The maximum number of open database connections in the datastore now defaults to 100 instead of unlimited (#4656)
- Agents now shut down when they can't synchronize entries with the server due to an unknown authority error (#4617)

### Removed

- Agents no longer maintains agent SVID and bundle information in the legacy paths in the data directory (#4717)

## [1.8.6] - 2023-12-07

### Security

- Updated to Go 1.21.5 to address CVE-2023-39326

## [1.8.5] - 2023-11-22

### Added

- All credential types supported by Azure can now be used in `azure_msi` NodeAttestor plugin and `azure_key_vault` KeyManager plugin (#4568)
- `EnableHostnameLabel` field in Server and Agent `telemetry` configuration section that enables addition of a hostname label to metrics (#4584)

### Changed

- Agent SDS API now provides a SPIFFEValidationContext as the default CertificateValidationContext when the Envoy version cannot be determined (#4618)
- Server CAs now contain a `serialNumber` attribute in the `Subject` DN (#4585)
- Improved accuracy of Agent log message for SVID renewal events (#4654)

### Deprecated

- `use_msi` configuration fields in `azure_msi` NodeAttestor plugin and `azure_key_vault` KeyManager plugin are deprecated in favor of the chained Azure SDK credential loading strategy (#4568)

### Fixed

- Agent SDS API now provides correct CertificateValidationContext when Envoy registered in SPIRE after the first SDS request (#4611)

## [1.8.4] - 2023-11-07

### Security

- Updated to Go 1.21.4 to address CVE-2023-45283, CVE-2023-45284

## [1.8.3] - 2023-10-25

### Added

- SPIRE Agent distributes sync requests to the SPIRE server to mitigate thundering herd situations (#4534)
- Allow configuring prefixes for all metrics (#4535)
- Documentation improvements (#4579, #4569)

### Changed

- SPIRE Agent performs the initial sync more aggressively when tuned with a longer sync interval (#4479)

### Fixed

- Release artifacts have the correct version information (#4564)
- The SPIRE Agent `insecureBootstrap` and `trustBundleUrl` configurables are now mutually exclusive (#4532)
- Bug preventing JWT-SVIDs from being minted when a Credential Composer plugin is configured (#4489)

## [1.8.2] - 2023-10-12

### Security

- Updated to google.golang.org/grpc v1.58.3 and golang.org/x/net v0.17.0 to address CVE-2023-39325, CVE-2023-44487

## [1.8.1] - 2023-10-10

### Security

- Updated to Go 1.21.3 to address CVE-2023-39325, CVE-2023-44487

## [1.8.0] - 2023-09-20

### Added

- `azure_key_vault` KeyManager plugin (#4458)
- Server configuration to set refresh hint of local bundle (#4400)
- Support for batch entry deletion in `spire-server` CLI (#4371)
- `aws_iid` NodeAttestor can now be used in AWS Gov Cloud and China regions (#4427)
- `status_code` and `status_message` fields in SPIRE Agent logs on gRPC errors (#4262)

### Changed

- Bundle server configuration is now organized by endpoint profiles (#4476)
- Release artifacts are now statically linked with musl rather than glibc (#4491)
- Agent no longer requests unused SVIDs for node aliases they belong to, reducing server signing load (#4467)
- Entry IDs can now be optionally set by the client for BatchCreateEntry requests (#4477)

### Fixed

- Concurrent workload attestation using `systemd` plugin (#4360)
- Bug in `k8s` WorkloadAttestor plugin that failed attestation in some scenarios (#4468)
- Server can now be run on Linux arm64 when using SQLite (#4491)

### Removed

- Support for Envoy SDS v2 API (#4444)
- Server no longer cleans up stale data in the database on startup (#4443)
- Server no longer deletes entries with invalid SPIFFE IDs on startup (#4449)

## [1.7.6] - 2023-12-07

### Security

- Updated to Go 1.20.12 to address CVE-2023-39326

## [1.7.5] - 2023-11-07

### Security

- Updated to Go 1.20.11 to address CVE-2023-45283, CVE-2023-45284

## [1.7.4] - 2023-10-12

### Security

- Updated to google.golang.org/grpc v1.58.3 and golang.org/x/net v0.17.0 to address CVE-2023-39325, CVE-2023-44487

## [1.7.3] - 2023-10-10

### Security

- Updated to Go 1.20.10 to address CVE-2023-39325, CVE-2023-44487

## [1.7.2] - 2023-08-16

### Added

- `aws_s3` BundlePublisher plugin (#4355)
- SPIRE Server bundle endpoint now includes bundle sequence number (#4389)
- Telemetry in experimental Agent LRU cache (#4335)
- Telemetry in Agent Delegated Identity API (#4399)
- Documentation improvements (#4336, #4407)

### Fixed

- Server no longer unnecessarily activates its CA a second time on startup (#4368)

## [1.7.1] - 2023-07-27

### Added

- x509pop node attestor emits a new selector with the leaf certificate serial number (#4216)
- HTTPS server in the OIDC Discovery Provider can now be configured to use a certificate file (#4190)
- Option to log source information in server and agent logs (#4246)

### Changed

- Agent now has an exponential backoff strategy when syncing with the server (#4279)

### Fixed

- Regression causing X509 CAs minted by an UpstreamAuthority plugin to be rejected if they have the digitalSignature key usage set (#4352)
- SPIRE Agent cache bug resulting in workloads receiving JWT-SVIDs with incomplete audience set (#4309)
- The `spire-server agent show` command to properly show the "Can re-attest" attribute (#4288)

## [1.7.0] - 2023-06-14

### Added

- AWS IID Node Attestor now supports all regions, including GovCloud and regions in China (#4124)

### Fixed

- Systemd workload attestor fails with error `connection closed by user` (#4165)
- Reduced SPIRE Agent CPU usage during kubernetes workload attestation (#4240)

### Removed

- Envoy SDSv2 API is deprecated and now disabled by default (#4228)

## [1.6.5] - 2023-07-27

### Fixed

- Regression causing X509 CAs minted by an UpstreamAuthority plugin to be rejected if they have the digitalSignature key usage set (#4352)

## [1.6.4] - 2023-05-17

### Added

- ARM64 binaries are now included in the release artifacts (#4143)
- Various build script improvements (#4062, #4081, #4096, #4127)
- Various doc improvements (#4076)
- Workload API hint support (#3993, #4074)
- Improved performance when listing queries for PostgreSQL (#4111)
- Support for SPIFFE bundle sequence numbers (#4061)
- New Systemd Workload Attestor plugin (#4058)
- New [BundlePublisher](https://github.com/spiffe/spire-plugin-sdk/blob/v1.6.4/proto/spire/plugin/server/bundlepublisher/v1/bundlepublisher.proto) plugin type (#4022)
- New `agent purge` command for removing stale agent records (#3982)

### Fixed

- Bug determining if an entry was unique (#4063)

## [1.6.3] - 2023-04-12

### Added

- Entry API responses now include the `created_at` field (#3975)
- `spire-server agent` CLI commands and Agent APIs now show if agents can be re-attested and supports `by_can_reattest` filtering (#3880)
- Entry API along with `spire-server entry create`, `spire-server entry show` and `spire-server entry update` CLI commands now support hint information, allowing hinting to workloads the intended use of the SVID (#3926, #3787)

### Fixed

- The `vault` UpstreamAuthority plugin to properly set the URI SAN (#3971)
- Node selector data related to nodes is now cleaned when deleting a node (#3873)
- Clean stale node selector data from previously deleted nodes (#3941)
- Regression causing a failure to parse JSON formatted and verbose HCL configuration for plugins (#3939, #3999)
- Regression where some workloads with active FetchX509SVID streams were not notified when an entry is removed (#3923)
- The federated bundle updater now properly logs the trust domain name (#3927)
- Regression causing X509 CAs minted by an UpstreamAuthority plugin to be rejected if they did not have a URI SAN (#3997)

## [1.6.2] - 2023-04-04

### Security

- Updated to Go 1.20.3 to address CVE-2023-24534

## [1.6.1] - 2023-03-1

### Fixed

- Different CA TTL than configured (#3934)

## [1.6.0] - 2023-02-28

### Added

- Support for customization of SVID and CA attributes through CredentialComposer plugins (#3819, #3832, #3862, #3869)
- Experimental support to validate container images signatures through sigstore selectors (#3159)
- Published scratch images now support ARM64 architecture (#3607)
- Published scratch images are now signed using Sigstore (#3707)
- `spire-server mint` and `spire-server token generate` CLI commands now support the `-output` flag (#3800)
- `spire-agent api` CLI command now supports the `-output` flag (#3818)
- Release images now include a non-root user and default folders (#3811)
- Agent accepts bootstrap bundles in SPIFFE format (#3753)
- Database index for registration entry hint column (#3828)

### Changed

- Plugins are configured and executed in the order they are defined (#3797)
- Documentation improvements (#3826, #3842, #3870)

### Fixed

- Server crash when authorization layer was unable to talk to the datastore (#3829)
- Timestamps in logs are now consistently in local time (#3734)

### Removed

- Non-scratch images are no longer published (#3785)
- `k8s-workload-registar` is no longer released and maintained (#3853)
- Unused database column `x509_svid_ttl` from `registered_entries` table (#3808)
- The deprecated `enabled` flag from InMem telemetry config (#3796)
- The deprecated `default_svid_ttl` configurable (#3795)
- The deprecated `omit_x509svid_uid` configurable (#3794)

## [1.5.6] - 2023-04-04

### Added

- A log message in the k8s-workload-registrar webhook when validation fails (#4011)

### Security

- Updated to Go 1.19.8 to address CVE-2023-24534

## [1.5.5] - 2023-02-14

### Security

- Updated to Go 1.19.6 and golang.org/x/net v0.7.0 to address CVE-2022-41723, CVE-2022-41724, CVE-2022-41725.

## [1.5.4] - 2023-01-12

### Added

- Support to run SPIRE as a Windows service (#3625)
- Configure admin SPIFFE IDs from federated trust domains (#3642)
- New selectors in the `aws_iid` NodeAttestor plugin (#3640)
- Support for additional upstream root certificates to the `awssecret` UpstreamAuthority plugin (#3578)
- Serial number and revision number to SVID minting logging (#3699)
- `spire-server federation` CLI commands now support the `-output` flag (#3660)

### Fixed

- Service configurations provided by the gRPC resolver are now ignored by SPIRE Agent (#3712)
- CLI commands that supported the `-output` flag now properly shows the default value for the flag (#3713)

## [1.5.3] - 2022-12-14

### Added

- A new `gcp_kms` KeyManager plugin is now available (#3410, #3638, #3653, #3655)
- `spire-server agent`, `spire-server bundle`, and `spire-server entry` CLI commands now support `-output` flag (#3523, #3624, #3628)

### Changed

- SPIRE-managed files on Windows no longer inherit permissions from parent directory (#3577, #3604)
- Documentation improvements (#3534, #3546, #3461, #3565, #3630, #3632, #3639,)

### Fixed

- oidc-discovery-provider healthcheck HTTP server now binds to all network interfaces for visibility outside containers using virtual IP (#3580)
- k8s-workload-registrar CRD and reconcile modes now have correct example leader election RBAC YAML (#3617)

## [1.5.2] - 2022-12-06

### Security

- Updated to Go 1.19.4 to address CVE-2022-41717.

## [1.5.1] - 2022-11-08

### Fixed

- The deprecated `default_svid_ttl` configurable is now correctly observed after fixing a regression introduced in 1.5.0 (#3583)

## [1.5.0] - 2022-11-02

### Added

- X.509-SVID and JWT-SVID TTLs can now be configured separately at both the entry-level and Server default level (#3445)
- Entry protobuf type in `/v1/entry` API includes new `jwt_svid_ttl` field (#3445)
- `k8s-workload-registrar` and `oidc-discovery-provider` CLIs now print their version when the `-version` flag is set (#3475)
- Support for customizing SPIFFE ID paths of SPIRE Agents attested with the `azure_msi` NodeAttestor plugin (#3488)

### Changed

- Entry `ttl` protobuf field in `/v1/entry` API is renamed to `x509_ttl` (#3445)
- External plugins can no longer be named `join_token` to avoid conflicts with the builtin plugin (#3469)
- `spire-server run` command now supports DNS names for the configured bind address (#3421)
- Documentation improvements (#3468, #3472, #3473, #3474, #3515)

### Deprecated

- `k8s-workload-registrar` is deprecated in favor of [SPIRE Controller Manager](https://github.com/spiffe/spire-controller-manager) (#3526)
- Server `default_svid_ttl` configuration field is deprecated in favor of `default_x509_svid_ttl` and `default_jwt_svid_ttl` fields (#3445)
- `-ttl` flag in `spire-server entry create` and `spire-server entry update` commands is deprecated in favor of `-x509SVIDTTL` and `-jwtSVIDTTL` flags (#3445)
- `-format` flag in `spire-agent fetch jwt` CLI command is deprecated in favor of `-output` flag (#3528)
- `InMem` telemetry collector is deprecated and no longer enabled by default (#3492)

### Removed

- NodeResolver plugin type and `azure_msi` builtin NodeResolver plugin (#3470)

## [1.4.7] - 2023-02-14

### Security

- Updated to Go 1.19.6 and golang.org/x/net v0.7.0 to address CVE-2022-41723, CVE-2022-41724, CVE-2022-41725.

## [1.4.6] - 2022-12-06

### Security

- Updated to Go 1.19.4 to address CVE-2022-41717.

## [1.4.5] - 2022-11-01

### Security

- Updated to Go 1.19.3 to address CVE-2022-41716. This vulnerability only affects users configuring external Server or Agent plugins on Windows.

## [1.4.4] - 2022-10-05

### Added

- Experimental support for limiting the number of SVIDs in the agent's cache (#3181)
- Support for attesting Envoy proxy workloads when Istio is configured with holdApplicationUntilProxyStarts (#3460)

### Changed

- Improved bundle endpoint misconfiguration diagnostics (#3395)
- OIDC Discovery Provider endpoint now has a timeout to read request headers (#3435)
- Small documentation improvements (#3443)

## [1.4.3] - 2022-10-04

### Security

- Updated minimum TLS version to 1.2 for the k8s-workload-registrar CRD mode webhook and the oidc-discovery-provider when using ACME

## [1.4.2] - 2022-09-07

### Added

- The X509-SVID Subject field now contains a unique ID to satisfy RFC 5280 requirements (#3367)
- Agents now shut down when banned (#3308)

### Changed

- Small documentation improvements (#3309, #3377)

## [1.4.1] - 2022-09-06

### Security

- Updated to Go 1.18.6 to address CVE-2022-27664

## [1.4.0] - 2022-08-08

### Added

- Support for Windows workload attestation on Kubernetes (#3191)
- Support for using RSA keys with Workload X509-SVIDs (#3237)
- Support for anonymous authentication to the Kubelet secure port when performing workload attestation on Kubernetes (#3273)

### Deprecated

- The Node Resolver plugin type (#3272)

### Fixed

- Persistence of the can_reattest flag during agent SVID renewal (#3292)
- A regression in behavior preventing an agent from re-attesting when it has been evicted (#3269)

### Changed

- The Azure Node Attestor to optionally provide selectors (#3272)
- The Docker Workload Attestor now fails when configured with unknown options (#3243)
- Improved CRI-O support with Kubernetes workload attestation (#3242)
- Agent data stored on disk has been consolidated to a single JSON file (#3201)
- Agent and server data directories on Windows no longer inherit permissions from parent directory (#3227)
- Endpoints exposed using named pipes explicitly deny access to remote callers (#3236)
- Small documentation improvements (#3264)

### Removed

- The deprecated webhook mode from the k8s-workload-registrar (#3235)
- Support for the configmap leader election lock type from the k8s-workload-registrar (#3241)

## [1.3.6] - 2022-11-01

### Security

- Updated to Go 1.18.8 to address CVE-2022-41716. This vulnerability only affects users configuring external Server or Agent plugins on Windows.

## [1.3.5] - 2022-10-04

### Security

- Updated minimum TLS version to 1.2 for the k8s-workload-registrar CRD mode webhook and the oidc-discovery-provider when using ACME

## [1.3.4] - 2022-09-06

### Security

- Updated to Go 1.18.6 to address CVE-2022-27664

## [1.3.3] - 2022-07-13

### Security

- Updated to Go 1.18.4 to address CVE-2022-1705, CVE-2022-32148, CVE-2022-30631, CVE-2022-30633, CVE-2022-28131, CVE-2022-30635, CVE-2022-30632, CVE-2022-30630, and CVE-2022-1962.

## [1.3.2] - 2022-07-08

### Added

- Support for K8s workload attestation when the Kubelet is run as a standalone component (#3163)
- Optional health check endpoints to the OIDC Discovery Provider (#3151)
- Pagination support to the server `entry show` command (#3135)

### Fixed

- A regression in workload SVID minting that caused DNS names not to be set in the SVID (#3215)
- A regression in the server that caused a panic instead of a clean shutdown if a plugin was misconfigured (#3166)

### Changed

- Directories for UDS endpoints are no longer created by SPIRE on Windows (#3192)

## [1.3.1] - 2022-06-09

### Added

- The `windows` workload attestor gained a new `sha256` selector that can attest the SHA256 digest of the workload binary (#3100)

### Fixed

- Database rows related to registration entries are now properly removed (#3127, #3132)
- Agent reduces bandwidth use by requesting only required information when syncing with the server (#3123)
- Issue with read-modify-write operations when using PostgreSQL datastore in hot standby mode (#3103)

### Changed

- FetchX509Bundles RPC no longer sends spurious updates that contain no changes (#3102)
- Warn if the built-in `join_token` node attestor is attempted to be overridden by an external plugin (#3045)
- Database connections are now proactively closed when SPIRE server is shut down (#3047)

## [1.3.0] - 2022-05-12

### Added

- Experimental Windows support (<https://github.com/spiffe/spire/projects/12>)
- Ability to revert SPIFFE cert validation to standard X.509 validation in Envoy (#3009, #3014, #3020, #3034)
- Configurable leader election resource lock type for the K8s Workload Registrar (#3030)
- Ability to fetch JWT SVIDs and JWT Bundles on behalf of workloads via the Delegated Identity API (#2789)
- CanReattest flag to NodeAttestor responses to facilitate future features (#2646)

### Fixed

- Spurious message to STDOUT when there is no plugin_data section configured for a plugin (#2927)

### Changed

- SPIRE entries with malformed parent or SPIFFE IDs are removed on server startup (#2965)
- SPIRE no longer prepends slashes to paths passed to the API when missing (#2963)
- K8s Workload Registrar retries up to 5 seconds to connect to SPIRE Server (#2921)
- Improved error messaging when unauthorized resources are requested via SDS (#2916)
- Small documentation improvements (#2934, #2947, #3013)

### Deprecated

- The webhook mode for the K8s Workload Register has been deprecated (#2964)

## [1.2.5] - 2022-07-13

### Security

- Updated to Go 1.17.12 to address CVE-2022-1705, CVE-2022-32148, CVE-2022-30631, CVE-2022-30633, CVE-2022-28131, CVE-2022-30635, CVE-2022-30632, CVE-2022-30630, and CVE-2022-1962.

## [1.2.4] - 2022-05-12

### Added

- Ability to revert SPIFFE cert validation to standard X.509 validation in Envoy (#3009,#3014,#3020,#3034)

## [1.2.3] - 2022-04-12

### Security

- Updated to Go 1.17.9 to address CVE-2022-24675, CVE-2022-28327, CVE-2022-27536

## [1.2.2] - 2022-04-07

### Added

- SPIRE Server and Agent log files can be rotated by sending the `SIGUSR2` signal to the process (#2703)
- K8s Workload Registrar CRD mode now supports registering "downstream" workloads (#2885)
- SPIRE can now be compiled on macOS machines with an Apple Silicon CPU (#2876)
- Small documentation improvements (#2851)

### Changed

- SPIRE Server no longer sets the `DigitalSignature` KeyUsage bit in its CA certificate (#2896)

### Fixed

- The `k8sbundle` Notifier plugin in SPIRE Server no longer consumes excessive CPU cycles (#2857)

## [1.2.1] - 2022-03-16

### Added

- The SPIRE Agent `fetch jwt` CLI command now supports JSON output (#2650)

### Changed

- OIDC Discovery Provider now includes the `alg` parameter in JWKs to increase compatibility  (#2771)
- SPIRE Server now gracefully stops plugin servers, allowing outstanding RPCs a chance to complete (#2722)
- SPIRE Server logs additional authorization information with RPC requests (#2776)
- Small documentation improvements (#2746, #2792)

### Fixed

- SPIRE Server now properly rotates signing keys when prepared or activated keys are lost from the database (#2770)
- The AWS IID node attestor now works with instance profiles which have paths (#2825)
- Fixed a crash in SPIRE Agent caused by a race on the agent cache (#2699)

## [1.2.0] - 2022-01-28

### Added

- SPIRE Server can now be configured to mint agent SVIDs with a specific TTL (#2667)
- A set of fixed admin SPIFFE IDs can now be configured in SPIRE Server (#2677)

### Changed

- Upstream signed CA chain is now validated to prevent misconfigurations (#2644)
- Improved SVID signing logs to include more context (#2678)
- The deprecated agent key file (`svid.key`) is no longer proactively removed by the agent (#2671)
- Improved errors when agent path template execution fails due to missing key (#2683)
- SPIRE now consumes the SVIDStore V1 interface published in the SPIRE Plugin SDK (#2688)

### Deprecated

- API support for paths without leading slashes in `spire.api.types.SPIFFEID` messages has been deprecated (#2686, #2692)
- The SVIDStore V1 interface published in SPIRE repository has been renamed to `svidstore.V1Unofficial` and is now deprecated in favor of the interface published in the SPIRE Plugin SDK (#2688)

### Removed

- The deprecated `domain` configurable has been removed from the SPIRE OIDC Discovery Provider (#2672)
- The deprecated `allow_unsafe_ids` configurable has been removed from SPIRE Server (#2685)

## [1.1.5] - 2022-05-12

### Added

- Ability to revert SPIFFE cert validation to standard X.509 validation in Envoy (#3009,#3014,#3020,#3034)

## [1.1.4] - 2022-04-13

### Security

- Updated to Go 1.17.9 to address CVE-2022-24675, CVE-2022-28327, CVE-2022-27536

## [1.1.3] - 2022-01-07

### Security

- Fixed CVE-2021-44716

## [1.1.2] - 2021-12-15

### Added

- SPIRE Agent now supports the Delegated Identity API for delegating SVID management to trusted platform components (#2481)
- The K8s Workload Registrar now supports configuring DNS name templates (#2643)
- SPIRE Server now logs a message when expired registration entries are pruned (#2637)
- OIDC Discovery Provider now supports setting the `use` property on the JWKs it serves (#2634)

### Fixed

- SPIRE Agent now provides reason for failure during certain kinds of attestation errors (#2628)

## [1.1.1] - 2021-11-17

### Added

- SPIRE Agent can now store SVIDs with Google Cloud Secrets Manager (#2595)

### Changed

- SPIRE Server downloads federated bundles a little sooner when federated relationships are added or updated (#2585)

### Fixed

- Fixed a regression in Percona XTRA DB Cluster support introduced in 0.12.2 (#2605)
- Kubernetes Workload Attestation fixed for Kubernetes 1.21+ (#2600)
- SPIRE Agent now retries failed removals of SVIDs stored by SVIDStore plugins (#2620)

## [1.1.0] - 2021-10-10

### Added

- SPIRE images are now published to GitHub Container Registry. They will continue to be published to Google Container Registry over the course of the next release (#2576,#2580)
- SPIRE Server now implements the [TrustDomain API](https://github.com/spiffe/spire-api-sdk/blob/main/proto/spire/api/server/trustdomain/v1/trustdomain.proto) and related CLI commands (<https://github.com/spiffe/spire/projects/11>)
- The SVIDStore plugin type has been introduced to enable, amongst other things, agentless workload scenarios (#2176,#2483)
- The TPM DevID Node Attestor emits a new `issuer:cn` selector with the common name of the issuing certificate (#2581)
- The K8s Bundle Notifier plugin now supports pushing the bundle to resources in multiple clusters (#2531)
- A built-in AWS Secrets Manager SVIDStore plugin has been introduced, which can push workload SVIDs into AWS secrets for use in Lambda functions, etc. (#2542)
- The agent and entry list commands in the CLI gained additional filtering capabilities (#2478,#2479)
- The GCP CAS UpstreamAuthority has a new `ca_pool` configurable to identify which CA pool the signing CA resides in (#2569)

### Changed

- With the GA release of GCP CAS, the UpstreamAuthority plugin now needs to know which pool the CA belongs to. If not configured, it will do a pessimistic scan of all pools to locate the correct CA. This scan will be removed in a future release (#2569)
- The K8s Workload Registrar now supports Kubernetes 1.22 (#2515,#2540)
- Self-signed CA certificates serial numbers are now conformant to RFC 5280 (#2494)
- The AWS KMS Key Manager plugin now creates keys with a very strict policy by default (#2424)
- The deprecated agent key file (`svid.key`) is proactively removed by the agent. It was only maintained to accommodate rollback from v1.0 to v0.12 (#2493)

### Removed

- Support for the deprecated Registration API has been removed (#2487)
- Legacy (v0) plugin support has been removed. All plugins must now be authored using the plugin SDK.
- The deprecated `service_account_whitelist` configurables have been removed from the SAT and PSAT Node Attestor plugins (#2543)
- The deprecated `projectid_whitelist` configurable has been removed from the GCP IIT Node Attestor plugin (#2492)
- The deprecated `bundle_endpoint` and `registration_uds_path` configurables have been removed from SPIRE Server (#2486,#2519)

### Fixed

- The GCP CAS UpstreamAuthority now works with the GA release of GCP CAS (#2569)
- Fixed a variety of issues with the scratch image, preparatory to publishing as the official image on GitHub Container Registry (#2582)
- Kubernetes Workload Attestor now uses the canonical path for the service account token (#2583)
- The server socketPath is now appropriately overridden via the configuration file (#2570)
- The server now restarts appropriately after undergoing forceful shutdown (#2496)
- The server CLI list commands now work reliably for large listings (#2456)

## [1.0.4] - 2022-05-13

### Added

- Ability to revert SPIFFE cert validation to standard X.509 validation in Envoy (#3009,#3014,#3020,#3034)

## [1.0.3] - 2022-01-07

### Security

- Fixed CVE-2021-44716

## [1.0.2] - 2021-09-02

### Added

- Experimental support for custom authorization policies based on Open Policy Agent (OPA) (#2416)
- SPIRE Server can now be configured to emit audit logs (#2297, #2391, #2394, #2396, #2442, #2458)
- Envoy SDS v3 API in agent now supports the SPIFFE Certificate Validator for federated SPIFFE authentication (#2435, #2460)
- SPIRE OIDC Discovery Provider now intelligently handles host headers (#2404, #2453)
- SPIRE OIDC Discovery Provider can now serve over HTTP using the `allow_insecure_scheme` setting (#2404)
- Metrics configuration options to filter out metrics and labels (#2400)
- The `k8s-workload-registrar` now supports identity template based workload registration (#2417)
- Enhancements in filtering support in server APIs (#2467, #2463, #2464, #2468)
- Improvements in logging of errors in peertracker (#2469)

### Changed

- CRD mode of the `k8s-workload-registrar` now uses SPIRE certificates for the validating webhook (#2321)
- The `vault` UpstreamAuthority plugin now continues retrying to renew tokens on failures until the lease time is exceeded (#2445)

### Fixed

- Fixed a nil pointer dereference when the deprecated `allow_unsafe_ids` setting was configured (#2477)

### Deprecated

- The SPIRE OIDC Discovery Provider `domain` configurable has been deprecated in favor of `domains` (#2404)

## [1.0.1] - 2021-08-05

### Added

- LDevID-based TPM attestation can now be performed via a new `tpm_devid` NodeAttestor plugin (#2111, #2427)
- Caller details are now logged for unauthorized Server API calls (#2399)
- The `aws_iid` NodeAttestor plugin now supports attesting nodes across multiple AWS accounts via AWS IAM role assumption (#2387)
- Added support for running the `k8s_sat` NodeAttestor plugin with Kubernetes v1.21 (#2423)
- Call counter metrics are now emitted for SPIRE Server rate limiters (#2422)
- SPIRE Server now logs a message on startup when configured TTL values may result in SVIDs with a shorter lifetime than expected (#2284)

### Changed

- Updated a trust domain validation error message to mention that underscores are valid trust domain characters (#2392)

### Fixed

- Fixed bugs that broke the ACME bundle endpoint when using the `aws_kms` KeyManager plugin (#2390, #2397)
- Fixed a bug that resulted in SPIRE Agent sending unnecessary updates over the Workload API (#2305)
- Fixed a bug in the `k8s_psat` NodeAttestor plugin that prevented it from being configured with kubeconfig files (#2421)

## [1.0.0] - 2021-07-08

### Added

- The `vault` UpstreamAuthority plugin now supports Kubernetes service account authentication (#2356)
- A new `cert-manager` UpstreamAuthority plugin is now available (#2274)
- SPIRE Server CLI can now be used to ban agents (#2374)
- SPIRE Server CLI now has `count` subcommands for agents, entries, and bundles (#2128)
- SPIRE Server can now be configured for SPIFFE federation using the configurables defined by the spec (#2340)
- SPIRE Server and Agent now expose the standard gRPC health service (#2057, #2058)
- SPIFFE bundle endpoint URL is now configurable in the `federates_with` configuration block (#2340)
- SPIRE Agent may now optionally provided unregistered callers with a bundle for SVID validation via the `allow_unauthenticated_verifiers` configurable (#2102)
- SPIRE Server JWT key type is now independently configurable via `jwt_key_type` (#1991)
- Registration entries can now be queried/filtered by `federates_with` when calling the entry API (#1967)

### Changed

- SPIRE Server's SVID now uses the key type configured as `ca_key_type` (#2269)
- Caller address is now logged for agent API calls resulting in an error (#2281)
- Agent SVID renewals are now logged by the server at the INFO level (#2309)
- Workload API JWT-SVID profile will now return an error if the caller is unidentified (#2369)
- Workload API JWT-SVID profile will no longer return non-SPIFFE claims on validated JWTs from foreign trust domains (#2372)
- SPIRE artifact tarball no longer extracts `.` to avoid inadvertent changes in directory permisions (#2219)
- SPIRE Server default socket path is now `/tmp/spire-server/private/api.sock` (#2075)
- SPIRE Agent default socket path is now `/tmp/spire-agent/public/api.sock` (#2075)

### Deprecated

- SPIRE Server federation configuration in the `federates_with` `bundle_endpoint` block is now deprecated (#2340)
- SPIRE Server `gcp_iit` NodeAttestor configurable `projectid_whitelist` is deprecated in favor of `projectid_allow_list` (#2253)
- SPIRE Server `k8s_sat` and `k8s_psat` NodeAttestor configurable `service_account_whitelist` is deprecated in favor of `service_account_allow_list` (#2253)
- SPIRE Server `registration_uds_path`/`-registrationUDSPath` configurable and flag has been deprecated in favor of `socket_path`/`-socketPath` (#2075)

### Removed

- SPIRE Server no longer supports SPIFFE IDs with UTF-8 (#2368)
- SPIRE Server no longer supports the legacy Node API (#2093)
- SPIRE Server experimental configurable `allow_agentless_node_attestors` has been removed (#2098)
- The `aws_iid` NodeResolver plugin has been removed as it has been obviated (#2191)
- The `noop` NodeResolver plugin has been removed (#2189)
- The `proto/spire` go module has been removed in favor of the new SDKs (#2161)
- The deprecated `enable_sds` configurable has been removed (#2021)
- The deprecated `experimental bundle` CLI subcommands have been removed (#2062)
- SPIRE Server experimental configurables related to federation have been removed (#2062)
- SPIRE Server bundle endpoint no longer supports TLS signature schemes utilizing non-SHA256 hashes when ACME is enabled (#2397)

### Fixed

- Fixed a bug that caused health check failures in agents that have registration entries describing them (#2370)
- SPIRE Agent no longer logs a message when invoking a healthcheck via the CLI (#2058)
- Fixed a bug that caused federation to fail when using ACME in conjunction with the `aws_kms` KeyManager plugin (#2390)

## [0.12.3] - 2021-05-17

### Added

- The `k8s-workload-registrar` now supports federation (#2160)
- The `k8s_bundle` notifier plugin can now keep API service CA bundles up to date (#2193)
- SPIRE Server internal cache reload timing can now be tuned (experimental) (#2169)

### Changed

- Prometheus metrics that are emitted infrequently will no longer disappear after emission (#2239)
- The `k8s-workload-registrar` now uses paging to support very large deployments of 10,000+ pods (#2227)

### Fixed

- Fixed a bug that sometimes caused newly attested agents to not receive their full set of selectors (#2242)
- Fixed several bugs related to the handling of SPIRE Server API paging (#2251)

## [0.12.2] - 2021-04-14

### Added

- Added `aws_kms` server KeyManager plugin that uses the AWS Key Management Service (KMS) (#2066)
- Added `gcp_cas` UpstreamAuthority plugin that uses the Certificate Authority Service from Google Cloud Platform (#2172)
- Improved error returned during attestation of agents (#2159)
- The `aws_iid` NodeAttestor plugin now supports running in a location with no public internet access available for the server (#2119)
- The `k8s` notifier can now rotate Admission Controller Webhook CA Bundles (#2022)
- Rate limiting on X.509 signing and JWT signing can now be disabled (#2142)
- Added uptime metrics in server and agent (#2032)
- Calls to KeyManager plugins now time out at 30 seconds (#2044)
- Added logging when lookup of user by uid or group by gid fails in the `unix` WorkloadAttestor plugin (#2048)

### Changed

- The `k8s` WorkloadAttestor plugin now emits selectors for both image and image ID (#2116)
- HTTP readiness endpoint on agent now checks the health of the Workload API (#2015, #2087)
- SDS API in agent now returns an error if an SDS client requests resource names that don't exist (#2020)
- Bundle and k8s-workload-registrar endpoints now only accept clients using TLS v1.2+ (#2025)

### Fixed

- Registration entry update handling in CRD mode of the k8s-workload-registrar to prevent unnecessary issuance of new SVIDs (#2155)
- Failure to update CA bundle due to improper MySQL isolation level for read-modify-write operations (#2150)
- Regression preventing agent selectors from showing in `spire-server agent show` command (#2133)
- Issue in the token authentication method of the Vault Upstream Authority plugin (#2110)
- Reporting of errors in server entry cache telemetry (#2091)
- Agent logs an error and automatically shuts down when its SVID has expired, and it requires re-attestation (#2065)

## [0.12.1] - 2021-03-04

### Security

- Fixed CVE-2021-27098
- Fixed CVE-2021-27099
- Fixed file descriptor leak in peertracker

## [0.12.0] - 2020-12-17

### Added

- Debug endpoints (#1792)
- Agent support for SDS v3 API (#1906)
- Improved metrics handling (#1885, #1925, #1932)
- Significantly improved performance related to performing agent authorization lookups (#1859, #1896, #1943, #1944, #1956)
- Database indexes to attested node columns (#1912)
- Support for configuring Vault roles, namespaces, and re-authentication to the Vault UpstreamAuthority plugin (#1871, #1981)
- Support for non-renewable Vault tokens to the Vault UpstreamAuthority plugin (#1965)
- Delete mode for federated bundles to the bundle API (#1897)
- The CLI now reads JSON from STDIN for entry create/update commands (#1905)
- Support for multiple CA bundle files in x509pop (#1949)
- Added `ExpiresAt` to `entry show` output (#1973)
- Added `k8s_psat:agent_node_ip` selector (#1979)

### Changed

- The agent now shuts down when it is no longer attested (#1797)
- Internals now rely on new server APIs (#1849, #1878, #1907, #1908, #1909, #1913, #1947, #1982, #1998, #2001)
- Workload API now returns a standardized JWKS object (#1904)
- Log message casing and punctuation are more consistent with project guidelines (#1950, #1952)

### Deprecated

- The Registration and Node APIs are deprecated, and a warning is logged on use (#1997)
- The `registration_api` configuration section is deprecated in favor of `server_api` in the k8s-workload-registrar (#2001)

### Removed

- Removed some superfluous or otherwise unusable metrics and labels (#1881, #1946, #2004)

### Fixed

- Fixed CLI exit codes when entry create or update fails (#1990)
- Fixed a bug that could cause external plugins to become orphaned processes after agent/server shutdown (#1962)
- Fixed handling of the Vault PKI certificate chain (#2012, #2017)
- Fixed a bug that could cause some gRPC libraries to fail to connect to the server over HTTP/2 (#1968)
- Fixed Registration API to validate selector syntax (#1919)

### Security

- JWT-SVIDs that fail validation are no longer logged (#1953)

## [0.11.3] - 2021-03-04

### Security

- Fixed CVE-2021-27098
- Fixed CVE-2021-27099
- Fixed file descriptor leak in peertracker

## [0.11.2] - 2020-10-29

### What's New

- Error messages related to a specific class of software bugs are now rate limited (#1901)

### What's Changed

- Fixed an issue in the Upstream Authority plugin that could result in a delay in the propagation of bundle updates/changes (#1917)
- Fixed error messages when attestation is disabled (#1899)
- Fixed some incorrectly-formatted log messages (#1920)

## [0.11.1] - 2020-09-29

### What's New

- Added AWS PCA configurable allowing operators to provide additional CA certificates for inclusion in the bundle (#1574)
- Added a configurable to server for disabling rate limiting of node attestation requests (#1794, #1870)

### What's Changed

- Fixed Kubernetes Workload Registrar issues (#1814, #1818, #1823)
- Fixed BatchCreateEntry return value to match docs, returning the contents of an entry if it already exists (#1824)
- Fixed issue preventing brand-new deployments from downgrading successfully (#1829)
- Fixed a regression introduced in 0.11.0 that caused external node attestor plugins that rely on binary data to fail (#1863)

## [0.11.0] - 2020-08-28

### What's New

- Introduced refactored server APIs (#1533, #1548, #1563, #1567, #1568, #1571, #1575, #1576, #1577, #1578, #1582, #1585, #1586, #1587, #1588, #1589, #1590, #1591, #1592, #1593, #1594, #1595, #1597, #1604, #1606, #1607, #1613, #1615, #1617, #1622, #1623, #1628, #1630, #1633, #1641, #1643, #1646, #1647, #1654, #1659, #1667, #1673, #1674, #1683, #1684, #1689, #1690, #1692, #1693, #1694, #1701, #1708, #1727, #1728, #1730, #1733, #1734, #1739, #1749, #1753, #1768, #1772, #1779, #1783, #1787, #1788, #1789, #1790, #1791)
- Unix workloads can now be attested using auxiliary group membership (#1771)
- The Kubernetes Workload Registrar now supports two new registration modes (`crd` and `reconcile`)

### What's Changed

- Federation is now a stable feature (#1656, #1737, #1777)
- Removed support for the `UpstreamCA` plugin, which was deprecated in favor of the `UpstreamAuthority` plugin in v0.10.0 (#1699)
- Removed deprecated `upstream_bundle` server configurable. The server now always use the upstream bundle as the trust bundle (#1702)
- The server's AWS node attestor subsumed all the functionality of the node resolver, which has been deprecated (#1705)
- Removed pluggability of the DataStore interface, restricting use to the current built-in `sql` plugin (#1707)
- Unknown config options now make the server and agent fail to start (#1714)
- Improved registration entry change detection on agent (#1720)
- `/tmp/agent.sock` is now the default socket path for the agent (#1738)

## [0.10.2] - 2021-03-04

### Security

- Fixed CVE-2021-27098
- Fixed file descriptor leak in peertracker

## [0.10.1] - 2020-06-23

### What's New

- `vault` as Upstream Authority built-in plugin (#1611, #1632)
- Improved configuration file docs to list all possible configuration settings (#1608, #1618)

### What's Changed

- Improved container ID parsing from cgroup path in the `docker` workload attestor plugin (#1605)
- Improved container ID parsing from cgroup path in the `k8s` workload attestor plugin (#1649)
- Envoy SDS support is now always on (#1579)
- Errors on agent SVID rotation are now fatal if the agent's current SVID has expired, forcing an agent restart (#1584)

## [0.10.0] - 2020-04-22

- Added support for JWT-SVID in nested SPIRE topologies (#1388, #1394, #1396, #1406, #1409, #1410, #1411, #1415, #1416, #1417, #1423, #1440, #1455, #1458, #1469, #1476)
- Reduced database load under certain configurations (#1439)
- Agent now proactively rotates workload SVIDs in response to registration updates (#1441, #1477)
- Removed redundant telemetry counter in agent cache manager (#1445)
- Added environment variable config templating support (#1453)
- Added CreateEntryIfNotExists RPC to Registration API (#1464)
- The X.509 CA key now defaults to EC P-256 instead of EC P-384 (#1468)
- Added `validate` subcommand to the SPIRE Server and SPIRE Agent CLIs to validate the configuration file (#1471, #1489)
- Removed deprecated `ttl` configurable from upstreamauthority plugins (#1482)
- Fixed a bug which resulted in incorrect SHA for certain types of workloads (#1405)
- OIDC Discovery Provider now supports listening on a Unix Domain Socket (#1408)
- Fixed a bug that could lead to agent eviction if a crash occurred during agent SVID rotation (#1399)
- The `upstream_bundle` configurable now defaults to true, and is marked as deprecated (#1404)
- OIDC Discovery Provider and the Kubernetes Workload Registrar release binaries are now available via the `spire-extras` tarball (#1424)
- Introduced new plugin type UpstreamAuthority, which supports both X509-SVID and JWT-SVID as well as the ability to push upstream changes into SPIRE Server (#1388, #1394, #1406, #1455)
- AWS PCA, AWS Secrets, Disk and SPIRE UpstreamCA plugins have been ported to the UpstreamAuthority type (#1411, #1409, #1410, #1415)
- Introduced a new RPC `PushJWTKeyUpstream` in the Node API for publishing JWT-SVID signing keys from downstream servers (#1416)
- Introduced a new RPC `FetchBundle` in the Node API for fetching an up-to-date bundle (#1458)
- AWS PCA UpstreamAuthority plugin endpoint is now configurable (#1498)
- The UpstreamCA plugin type is now marked as deprecated in favor of the UpstreamAuthority plugin type (#1406)

## [0.9.4] - 2021-03-04

### Security

- Fixed CVE-2021-27098
- Fixed file descriptor leak in peertracker

## [0.9.3] - 2020-03-05

- Significantly reduced the server's database load (#1350, #1355, #1397)
- Improved consistency in SVID propagation time for some cases (#1352)
- AWS IID node attestor now supports the v2 metadata service (#1369)
- SQL datastore plugin now supports leveraging read-only replicas (#1363)
- Fixed a bug in which CA certificates may have an empty Subject if incorrectly configured (#1387)
- Server now logs an agent ID when an invalid agent makes a request (#1395)
- Fixed a bug in which the server CLI did not correctly show entries when querying with multiple selectors (#1398)
- Registration API now has an RPC for listing entries that supports paging (#1392)

## [0.9.2] - 2020-01-14

- Fixed a crash when a key protecting the bundle endpoint is removed (#1326)
- Bundle endpoint client now supports Web-PKI authenticated endpoints (#1327)
- SPIRE now warns if the CA TTL will result in shorter-than-expected SVID lifetimes (#1294)

## [0.9.1] - 2019-12-19

- Agent cache file writes are now atomic, more resilient (#1267)
- Introduced Google Cloud Storage bundle notifier plugin for server (#1227)
- Server and agent now detect unknown configuration options in supported blocks (#1289, #1299, #1306, #1307)
- Improved agent response to heavy server load through use of request backoffs (#1270)
- The in-memory telemetry sink can now be disabled, and will be by default in a future release (#1248)
- Agents will now re-balance connections to servers (and re-resolve DNS) automatically (#1265)
- Improved behavior of M3 duration telemetry (#1262)
- Fixed a bug in which MySQL deadlock may occur under heavy attestation load (#1291)
- KeyManager "disk" now emits a friendly error when directory option is missing (#1313)

## [0.9.0] - 2019-11-14

- Users can now opt out of workload executable hashing when enabling the workload path as a selector (#1078)
- Added M3 support to telemetry and other telemetry and logging improvements (#1059, #1085, #1086, #1094, #1102, #1122,#1138,#1160,#1186,#1208)
- SQL auto-migration can be disabled (#1089)
- SQL schema compatibility checks are aligned with upgrade compatibility guarantees (#1089)
- Agent CLI can provide information on attested nodes (#1098)
- SPIRE can tolerate small SVID expiration periods (#1115)
- Reduced Docker image sizes by roughly 25% (#1140)
- The `upstream_bundle` configurable is deprecated (#1147)
- Agents can be configured to bootstrap insecurely with SPIRE Servers for ease of evaluation (#1148)
- The issuer claim in JWT-SVIDs can be customized (#1164)
- SPIRE Server supports a wider variety of signing key types (#1169)
- New OIDC discovery provider that serves a compatible JWKS document with signing keys from the trust domain (#1170,#1175)
- New Upstream CA plugin that signs SPIRE Server CA CSRs using a Private Ceriticate Authority in AWS Certificate Manager (#1172)
- Agents respond more predictably when making requests to an overloaded SPIRE Server (#1182)
- Docker Workload Attestor supports a wider variety of cgroup drivers (#1188)
- Docker Workload Attestor supports selection based on container environment variables (#1205)
- Fixed an issue in which Kubernetes workload attestation occasionally fails to identify the caller (#1216)

## [0.8.5] - 2021-03-04

### Security

- Fixed CVE-2021-27098
- Fixed file descriptor leak in peertracker

## [0.8.4] - 2019-10-28

- Fixed spurious agent synchronization failures during agent SVID rotation (#1084)
- Added support for [Kind](https://kind.sigs.k8s.io) to the Kubernetes Workload Attestor (#1133)
- Added support for ACME v2 to the bundle endpoint (#1187)
- Fixed a bug that could result in agent crashes after upgrading to 0.8.2 or newer (#1194)

## [0.8.3] - 2019-10-18

- Upgrade to Go 1.12.12 in response to CVE-2019-17596 (#1204)

## [0.8.2] - 2019-10-10

- Connection pool details in SQL DataStore plugin are now configurable (#1028)
- SQL DataStore plugin now emits telemetry (#998)
- The SPIFFE bundle endpoint now supports serving Web PKI via ACME (#1029)
- Fix Workload API socket permissions when enclosing directory is automatically created (#1048)
- The Kubernetes PSAT node attestor now emits node and pod label selectors (#1042)
- SVIDs can now be created directly against SPIRE server using the new `mint` feature (#1036)
- SPIRE agent behavior improved to more efficiently balance load across SPIRE servers (#1061)
- Significant SQL DataStore performance improvements (#1069, #1079)
- Kubernetes workload registrar now supports assigning SPIFFE IDs based on an annotation (#1047)
- Registration entries with an expiry set are now automatically pruned from the datastore (#1056)
- Fix bug that resulted in authorized workloads being denied SVIDs (#1103)

## [0.8.1] - 2019-07-19

- Failure to obtain peer information from a Workload API connection no longer brings down the agent (#946)
- Agent now detects expired cached SVID when it starts and will attempt to re-attest instead of failing (#1000)
- GCP IIT-based node attestation produces selectors for the project, zone, instance name, tags, service accounts, metadata and labels (#969, #1006, #1012)
- X.509 certificate serial numbers are now random 128-bit numbers (#999)
- Added SQL table indexes to SQL datastore to improve query performance (#1007)
- Improved metrics coverage (#931, #932, #935, #968)
- Plugins can now emit metrics (#990, #993)
- GCP CloudSQL support (#995)
- Experimental support for SPIFFE federation (#951, #983)
- Fixed a peertracker bug parsing /proc/PID/stat on Linux (#982)
- Fixed a bug causing occasional panics on shutdown when running on a BSD-based system (#970)
- Fixed a bug in the unix workload attestor failing attestation if the user or group lookup failed (#973)
- Server plugins can now query for attested agent information (#964)
- AWS Secrets UpstreamCA plugin can now authenticate to AWS via a Role ARN (#938, #963)
- K8S Workload Attestor now works with Docker's systemd cgroup driver (#950)
- Improved documentation and examples (#915, #916, #918, #926, #930, #940, #941, #948, #954, #955, #1014)
- Fixed SSH-based node attested agent IDs to be URL-safe (#944)
- Fixed bug preventing agent bootstrapping when an UpstreamCA is used in conjunction with `upstream_bundle = false` (#939)
- Agent now properly handles signing SVIDs for multiple registration entries mapped to the same SPIFFE ID (#929)
- Agent Node Attestor plugins no longer have to determine the agent ID (#922)
- GCP IIT node attestor can now be configured with the host used to obtain the token (#917)
- Fixed race in bundle pruning for HA deployments (#919)
- Disk UpstreamCA plugin now supports intermediate CAs (#910)
- Docker workload attestation now retries connections to the Docker deamon on transient failures (#901)
- New Kubernetes Workload Registrar that automatically registers Kubernetes workloads (#885, #953)
- Logs can now be emitted in JSON format (#866)

## [0.8.0] - 2019-05-20

- Fix a bug in which the agent periodically logged connection errors (#906)
- Kubernetes SAT node attestor now supports the TokenReview API (#904)
- Agent cache refactored to improve memory management and fix a leak (#863)
- UpstreamCA "disk" will now reload cert and keys when needed (#903)
- Introduced Nested SPIRE: server clusters can now be chained together (#890)
- Fix a bug in AWS IID NodeResolver with instance profile lookup (#888)
- Improved workload attestation and fixed a security bug related to PID reuse (#886)
- New Kubernetes bundle notifier for keeping a bundle configmap up-to-date (#877)
- New plugin type Notifier for programmatically taking action on important events (#877)
- New NodeAttestor based on SSH certificates (#868, #870)
- v2 client library for Workload API interaction (#841)
- Back-compat bundle management code removed - bundle is now handled correctly (#858, #859)
- Plugins can now expose auxiliary services and consume host-based services (#840)
- Fix bug preventing agent recovery prior to its first SVID rotation (#839)
- Agent and server can now export telemetry to Prometheus, Statsd, DogStatsd (#817)
- Fix bug in SDS API that prevented updates following Envoy restart (#820)
- Kubernetes workload attestor now supports using the secure port (#814)
- Support for TLS-protected connections to MySQL (#821)
- X509-SVID can now include an optional CN/DNS SAN (#798)
- SQL DataStore plugin now supports MySQL (#784)
- Fix bug preventing agent from reconnecting to a new server after an error (#795)
- Fix bug preventing agent from shutting down when streams are open (#790)
- Registration entries can now have an expiry and be pruned automatically (#776, #793)
- New Kubernetes NodeAttestor based on PSAT for node specificity (#771, #860)
- New UpstreamCA plugin for AWS secret manager (#751)
- Healthcheck commands exposed in server and agent (#758, #763)
- Kubernetes workload attestor extended with additional selectors (#720)
- UpstreamCA "disk" now supports loading multiple key types (#717)

## [0.7.3] - 2019-02-11

- Agent can now expose Envoy SDS API for TLS certificate installation rotation (#667)
- Agent now automatically creates its configured data dir if it doesn't exist (#678)
- Agent panic fixed in the event that rotation is attempted from non-attested node (#684)
- Docker workload attestor plugin introduced (#687)
- Agent and server no longer force a configured umask, upgrades it if too permissive (#686)
- Registration entry CLI utility now supports --node entry distinction (#695)
- Server can now evict previously-attested agents (#693)
- Official docker images are now published on build and release (#700)

## [0.7.2] - 2019-01-23

- Fix non-random UUID bug by moving to gofrs-maintained uuid pkg (#659)
- Server now supports multiple node resolvers (#652)
- Server no longer allows agent to specify X.509 Subject value (#663)
- Registration API is now authenticated, can be reached remotely (#656)
- Fixed debug log message in the Node API handler (#666)
- Agent's KeyManager interface updated for better durability (#669)
- Use FQDN in the GCP Node Attestor to prevent reliance on shortname resolution (#672)
- Upgrade to Go 1.11.5 in response to CVE-2019-6486 (#690)

## [0.7.1] - 2018-12-20

- Documentation updates for Azure plugins, agent, server (#629, #631, #642, #651, #654)
- Intermediate certificates now included in bundle for compatibility with 0.6 (#633)
- Attestation now fails if NodeResolver encounters an error (#634)
- Fix bootstrap bug when `upstream_bundle` is not set (#639)
- Additional telemetry points added, introduced telemetry in server (#640)
- CLI utilities now print TTL value of `default` instead of `0` when not set (#645)
- Fix bug in CLI utilities causing them to write PEM files with the wrong header (#647)
- Go runtime upgraded in response to CVE-2018-16875 (#653)
- Server now detects and prevents trust domain configuration change (#644)
- Fix vulnerability in which X.509 path validation is not performed on node API (#655)

## [0.7.0] - 2018-11-08

- JWT Support (#616)
- Workload API now returns intermediate chains (#611)
- UNIX attestor now returns binary path and sha256 (#590)
- UNIX attestor now returns effective user and group name (#589)
- Node API now ratelimits expensive calls (#577)
- Soft delete disabled in SQL datastore plugin (#560)
- Basic federation support (#559, #563, #581, #582)
- Kubernetes node attestor (#557)
- AWS node resolver builtin (#554)
- Azure node attestor (#551)
- Azure node resolver (#553)
- KeyManager plugin interface for server (#539)
- Disk-based KeyManager server plugin (#532)
- x509pop now supports intermediate chains (#524)
- Fix bug that resulted in some SVIDs outliving CA (#520)
- Let agent fail over to different server on failure (#561)
- Node attestors can now return selectors (#516)
- Improved SPIFFE ID validation (#513, #515)

## [0.6.2] - 2018-09-12

- Support for Azure node attestation (#551)
- Support for Azure node resolution (#553)
- Updated DNS resolution to support DNS-based HA failover (#561)
- Updated x509pop challenge to strengthen against signature replay attacks (#562)
- Removed sql plugin soft delete for better space management (#560)
- Performance improvements and bugfixes in sql plugin (#564)
- Support for HTTP/HTTPS CONNECT proxies (#568, #585)
- Updated Node API to perform ratelimiting (#577)

## [0.6.1] - 2018-07-27

- Fixed SVID renewal bug (#520)
- Support separate file for intermediates in x509pop node attestor (#524)
- Allow node attestors to provide supplemental selectors (#516)
- ServerCA "memory" can now optionally persist keys to disk (#532)
- Config file updates so spire commands can be run from any CWD (#541)
- Minor doc/example fixes (#535)

## [0.6.0] - 2018-06-26

- Added GCP Instance Identity Token (IIT) node attestation.
- Added X509 Proof-of-Possession node attestation.
- Added challenge/response support to node attestation API.
- SQL datastore plugin renamed. Now includes support for PostgresSQL.
- Improved k8s workload attestation resilience.
- Lots of bug fixes.
