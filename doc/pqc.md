# Post-Quantum Cryptography (PQC) in SPIRE

SPIRE supports post-quantum cryptography across two complementary layers:

1. **Post-quantum key exchange (ML-KEM over TLS 1.3):** Protects SPIRE control-plane and federation TLS handshakes against harvest-now, decrypt-later attacks using hybrid ML-KEM curves (`X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`).
2. **Post-quantum signatures (ML-DSA / FIPS 204):** Supports `ml-dsa-44`, `ml-dsa-65`, and `ml-dsa-87` key types for X.509 CAs, X509-SVIDs, JWT-SVIDs, and WIT-SVIDs.

## Requiring ML-KEM for SPIRE TLS Connections

Set top-level `require_pq_kem = true` to require TLS 1.3 with only post-quantum-safe hybrid KEMs (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`).

> **Note:** `experimental.require_pq_kem` is deprecated and remains supported with a `deprecated_config` warning for one minor release cycle. Migrate existing configurations to top-level `require_pq_kem`.

### Scope of `require_pq_kem` vs. `tls_config`

| Component / Connection | `require_pq_kem` | `tls_config` (`min_tls_version`, `curve_preferences`) |
| :--- | :--- | :--- |
| SPIRE Server gRPC TCP API listener | Enforced (inbound) | Enforced (inbound) |
| SPIRE Server Federation Bundle HTTPS listener | Enforced (inbound) | Enforced (inbound) |
| SPIRE Server Federation Bundle outbound client | Enforced (outbound) | Not applied |
| SPIRE Server `UpstreamAuthority "spire"` client | Enforced (outbound) | Not applicable |
| SPIRE Agent outbound mTLS gRPC client to Server | Enforced (outbound) | Not applied |
| SPIRE Agent terminating listeners (Broker API, Prometheus) | Enforced (inbound) | Enforced (inbound) |
| SPIRE Server Prometheus HTTPS listener | Enforced (inbound) | Enforced (inbound) |
| OIDC Discovery Provider HTTPS listener | Not applicable | Enforced (inbound) |
| External plugin connections (SQL datastore, KMS/Vault plugins) | Plugin-managed | Plugin-managed |

When `require_pq_kem = true` is configured alongside `tls_config`, `require_pq_kem` takes precedence and overrides `min_tls_version` (enforcing at least TLS 1.3) and `curve_preferences` (restricting curves to ML-KEM hybrids). SPIRE logs a warning at startup if `tls_config` specifies classical curves or TLS 1.2 while `require_pq_kem = true`.

For inbound endpoints that must accept both PQC-capable and classical clients during a gradual migration, leave `require_pq_kem = false` and configure `tls_config` with `X25519MLKEM768` preferred ahead of classical fallback curves (for example, `["X25519MLKEM768", "X25519", "secp256r1"]`).

## Configuring ML-DSA (FIPS 204) Keys

SPIRE supports `ml-dsa-44`, `ml-dsa-65`, and `ml-dsa-87` across server CAs, agent SVIDs, and workload SVIDs:

- **SPIRE Server:** `ca_key_type` (X.509 and JWT CAs) and `jwt_key_type` (optional JWT CA override).
- **SPIRE Agent:** `agent_svid_key_type` (agent X509-SVID) and `workload_x509_svid_key_type` (workload X509-SVIDs).

### KeyManager Plugin Compatibility

ML-DSA key types are currently supported by the following built-in KeyManager plugins:

- **Server KeyManager:** `disk`, `memory`, `aws_kms`.
- **Agent KeyManager:** `disk`, `memory`.

Other built-in server KeyManager plugins (`azure_key_vault`, `gcp_kms`, `hashicorp_vault`, `kmip`) do not yet support ML-DSA key types. See [SPIRE Server Configuration](spire_server.md#ml-dsa-keys) for the current list.

## Example Configurations

### SPIRE Server (HCL)

```hcl
server {
    bind_address = "0.0.0.0"
    bind_port = "8081"
    trust_domain = "example.org"
    data_dir = "/opt/spire/data/server"

    ca_key_type = "ml-dsa-65"
    jwt_key_type = "ml-dsa-65"
    require_pq_kem = true
}
```

### SPIRE Agent (HCL)

```hcl
agent {
    server_address = "spire-server.example.org"
    server_port = "8081"
    trust_domain = "example.org"
    data_dir = "/opt/spire/data/agent"

    agent_svid_key_type = "ml-dsa-65"
    workload_x509_svid_key_type = "ml-dsa-65"
    require_pq_kem = true
}
```

### Nested SPIRE (`UpstreamAuthority "spire"`)

```hcl
plugins {
    UpstreamAuthority "spire" {
        plugin_data {
            server_address = "upstream-spire-server.example.org"
            server_port = "8081"
            workload_api_socket = "/tmp/spire-agent/public/api.sock"
            require_pq_kem = true
        }
    }
}
```

## Rollout and Migration Considerations

1. **Upgrade order before enabling `require_pq_kem`:** Ensure all SPIRE Servers and SPIRE Agents (as well as any federated trust-domain bundle endpoints and upstream SPIRE servers) run a SPIRE release with ML-KEM support before enabling `require_pq_kem = true`. Enabling it on servers before agents support ML-KEM causes handshake failures.
2. **Staged ML-DSA rollout:** Because X509-SVIDs and trust bundles must be verified by workloads and peers, verify that workload TLS/JWT libraries support ML-DSA (FIPS 204) before switching `ca_key_type` or `workload_x509_svid_key_type`. SPIRE supports mixed classical and ML-DSA keys across CAs, agents, and workloads during rotation.
3. **Certificate and bundle sizes:** ML-DSA public keys and signatures are substantially larger than ECDSA/RSA equivalents (several kilobytes per certificate). Account for larger trust bundles, X509-SVID chains, and TLS handshake flights in proxies, load balancers, and federation endpoints.
4. **Workload TLS with ML-KEM:** Workloads using SPIRE-issued X509-SVIDs (classical or ML-DSA) negotiate ML-KEM based on the workload's own TLS library configuration (for example, Go's `crypto/tls` enables `X25519MLKEM768` by default).

## Related Documentation

- [SPIRE Server Configuration](spire_server.md)
- [SPIRE Agent Configuration](spire_agent.md)
- [UpstreamAuthority "spire" Plugin](plugin_server_upstreamauthority_spire.md)
