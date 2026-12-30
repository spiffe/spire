# Server plugin: NodeAttestor "x509pop"

*Must be used in conjunction with the [agent-side x509pop plugin](plugin_agent_nodeattestor_x509pop.md)*

The `x509pop` plugin attests nodes that have been provisioned with an x509
identity through an out-of-band mechanism. It verifies that the certificate is
rooted to a trusted set of CAs and issues a signature-based proof-of-possession
challenge to the agent plugin to verify that the node is in possession of the
private key.

The SPIFFE ID produced by the plugin is based on the certificate fingerprint,
where the fingerprint is defined as the SHA1 hash of the ASN.1 DER encoding of
the identity certificate. The SPIFFE ID has the form:

```xml
spiffe://<trust_domain>/spire/agent/x509pop/<fingerprint>
```

| Configuration         | Description                                                                                                                                                                                                                                    | Default                                                        |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| `mode`                | If `spiffe`, use the spire servers own trust bundle to use for validation. If `external_pki`, use the specified CA(s).                                                                                                                         | external_pki                                                   |
| `spiffe_prefix`       | The prefix of the SVID to use for matching valid SVIDS and exchanging them for Node SVIDs                                                                                                                                                      | /spire-exchange                                                |
| `ca_bundle_path`      | The path to the trusted CA bundle on disk. The file must contain one or more PEM blocks forming the set of trusted root CA's for chain-of-trust verification. If the CA certificates are in more than one file, use `ca_bundle_paths` instead. |                                                                |
| `ca_bundle_paths`     | A list of paths to trusted CA bundles on disk. The files must contain one or more PEM blocks forming the set of trusted root CA's for chain-of-trust verification.                                                                             |                                                                |
| `agent_path_template` | A URL path portion format of Agent's SPIFFE ID. Describe in text/template format.                                                                                                                                                              | See [Agent Path Template](#agent-path-template) for details    |
| `max_intermediates`   | Maximum number of intermediate certificates allowed in the certificate chain. This limit helps prevent resource exhaustion attacks.                                                                                                            | 4                                                              |
| `max_rsa_key_size`    | Maximum RSA key size in bits allowed in certificates. This limit helps prevent resource exhaustion attacks from excessively large keys.                                                                                                        | 8192                                                           |
| `verify_client_ip`    | If `true`, validates the connecting peer's IP against the leaf certificate's IP SANs. Attestation fails if no SAN matches. Reflects the immediate peer - may not represent true client origin behind load balancers.                           | false                                                          |
| `group_template`      | Go text/template used to derive a group value from the certificate. If empty, no group selector is produced. See [Group Template](#group-template).                                                                                            |                                                                |
| `allowed_groups`      | Allowlist of group values that may be emitted as selectors. A group produced by `group_template` must be in this list to be emitted. Required when `group_template` is set.                                                                    |                                                                |
| `extension_oids`      | List of certificate extension OIDs to expose as selectors. Each listed extension on the leaf whose value is a DER string is exposed as `x509pop:ext:oid:<OID>:<value>`. See [Extension Selectors](#extension-selectors).                       |                                                                |
| `hash_algorithm`      | Hash algorithm the agent must use to sign the proof-of-possession challenge. Supported values are `sha256` and `sha384`. See [Challenge Hash Algorithm](#challenge-hash-algorithm).                                                            | sha256                                                         |

A sample configuration:

```hcl
    NodeAttestor "x509pop" {
        plugin_data {
            ca_bundle_path = "/opt/spire/conf/server/agent-cacert.pem"

            # Change the agent's SPIFFE ID format
            # agent_path_template = "/{{ .PluginName }}/cn/{{ .Subject.CommonName }}"

            # Optional: Maximum number of intermediate certificates (default: 4)
            # max_intermediates = 4

            # Optional: Maximum RSA key size in bits (default: 8192)
            # max_rsa_key_size = 8192

            # Optional: Challenge-response hash algorithm (default: sha256)
            # hash_algorithm = "sha384"
        }
    }
```

## Selectors

| Selector         | Example                                                           | Description                                                                                                                                                                                                          |
|------------------|-------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Common Name      | `x509pop:subject:cn:example.org`                                  | The Subject's Common Name (see X.500 Distinguished Names)                                                                                                                                                            |
| SHA1 Fingerprint | `x509pop:ca:fingerprint:0beec7b5ea3f0fdbc95d0dd47f3c5bc275da8a33` | The SHA1 fingerprint as a hex string for each cert in the PoP chain, excluding the leaf.                                                                                                                             |
| SerialNumber     | `x509pop:serialnumber:0a1b2c3d4e5f`                               | The leaf certificate serial number as a lowercase hexadecimal string                                                                                                                                                 |
| San              | `x509pop:san:<key>:<value>`                                       | The san selectors on the leaf certificate. The expected format of the uri san is `x509pop://<trust_domain>/<key>/<value>`. One selector is exposed per uri san corresponding to x509pop uri scheme. string           |
| Group            | `x509pop:group:cluster/foo/identity-exchange`                     | A group derived from `group_template`. Only emitted when the derived value is in `allowed_groups`. See [Group Template](#group-template).                                                                            |
| Extension        | `x509pop:ext:oid:1.3.6.1.4.1.32473.1.1:web`                       | A leaf certificate extension listed in `extension_oids`. See [Extension Selectors](#extension-selectors).                                                                                                            |

## SVID Path Prefix

When `mode="spiffe"` the SPIFFE ID being exchanged must be prefixed by the specified `spiffe_prefix`. The prefix will be removed from the `.SVIDPathTrimmed` property before sending to the agent path template. If `spiffe_prefix` is set to `""`, all prefixes will be allowed, and the limiting logic will have to be implemented in the `agent_path_template`.

**Example:** If your trust domain is example.com and `spiffe_prefix` is set to its default value `/spire-exchange`, and [agent_path_template](#agent-path-template) is the default too, then the SPIFFE ID from the x509 identity `spiffe://example.com/spire-exchange/testhost` will be exchanged for `spiffe://example.com/spire/agent/x509pop/testhost`. If a SPIFFE ID with a different prefix is given, for example `spiffe://example.com/other/testhost`, it will not match the `spiffe_prefix` and will be rejected.

## Agent Path Template

Specifying the value of `agent_path_template` provides a way of customizing the format of generated SPIFFE IDs for agents. The default format for every mode is shown below

| `mode`         | `agent_path_template`                       |
|----------------|---------------------------------------------|
| `spiffe`       | `/{{ .PluginName }}/{{ .SVIDPathTrimmed }}` |
| `external_pki` | `/{{ .PluginName }}/{{ .Fingerprint }}`     |

The rendered template is appended to `/spire/agent`. It must start with `/{{ .PluginName }}/` so the agent ID stays under `/spire/agent/x509pop/`; otherwise the server rejects the attestation unless the `allow_nonconforming_agent_ids` [experimental server setting](spire_server.md) is enabled.

The template formatter is using Golang text/template conventions. It can reference values provided by the plugin or in a [golang x509.Certificate](https://pkg.go.dev/crypto/x509#Certificate).
Details about the template engine are available in the [template engine documentation](template_engine.md).

Some useful values are:

| Value                       | Description                                                                                  |
|-----------------------------|----------------------------------------------------------------------------------------------|
| .PluginName                 | The name of the plugin                                                                       |
| .Fingerprint                | The SHA1 fingerprint of the agent's x509 certificate                                         |
| .TrustDomain                | The configured trust domain                                                                  |
| .Subject.CommonName         | The common name field of the agent's x509 certificate                                        |
| .SerialNumberHex            | The serial number field of the agent's x509 certificate represented as lowercase hexadecimal |
| .SVIDPathTrimmed            | The SVID Path after trimming off the SVID prefix                                             |
| .URISanSelectors.&lt;key&gt;| The value of the URI San selector with key `<key>`                                           |

## Challenge Hash Algorithm

To prove possession of the private key, the agent signs a digest of the
server and agent nonces. For RSA keys the digest is signed using RSA-PSS with
the same hash; for ECDSA keys the digest itself is signed. `hash_algorithm`
selects the hash used for both the digest and the signature:

| Value    | Digest size |
|----------|-------------|
| `sha256` | 32 bytes    |
| `sha384` | 48 bytes    |

The server decides the algorithm and includes it in the challenge it sends to
the agent. Verification always uses the algorithm the server selected, so an
agent can not choose a different one. Any other value, including different
casing, fails configuration.

```hcl
    NodeAttestor "x509pop" {
        plugin_data {
            ca_bundle_path = "/opt/spire/conf/server/agent-cacert.pem"
            hash_algorithm = "sha384"
        }
    }
```

No agent-side configuration is needed; agents that support hash selection
follow the algorithm in the challenge.

### Compatibility

When `hash_algorithm` is unset or `sha256`, the challenge is identical to the one
sent by servers that predate this setting, so agents of any version can attest.

Agents that predate this setting ignore the hash selection and always respond
with SHA-256. When `hash_algorithm = "sha384"`, attestation of those agents fails
with a challenge response verification error; the server never falls back to
SHA-256. To roll out SHA-384, upgrade every agent that uses this plugin first,
then change the server setting. In a deployment with multiple servers, the
algorithm each agent must use depends on which server handles its attestation,
so keep the setting consistent across servers.

Selecting `sha384` only changes the proof-of-possession signature. It does not
change certificate chain verification, certificate signature algorithms, or the
SHA-1 fingerprints used in agent IDs and selectors, and does not by itself make
a deployment compliant with any particular regulatory or certification
requirement.

## Extension Selectors

`extension_oids` exposes leaf certificate extensions as node selectors, for PKIs that carry
host attributes such as role or environment in custom extensions. Each entry is an OID in
canonical dotted decimal form (no leading zeros or signs); invalid OIDs fail configuration.
A listed extension whose value is a DER string (UTF8String, PrintableString or IA5String)
produces `x509pop:ext:oid:<OID>:<value>`. Other extensions, other encodings, empty values and
selectors longer than 255 characters are ignored.

```hcl
    NodeAttestor "x509pop" {
        plugin_data {
            ca_bundle_path = "/opt/spire/conf/server/agent-cacert.pem"
            extension_oids = [
                "1.3.6.1.4.1.32473.1.1", # role
                "1.3.6.1.4.1.32473.1.2", # environment
            ]
        }
    }
```

A certificate with `web` in the `1.3.6.1.4.1.32473.1.1` extension then attests with
`x509pop:ext:oid:1.3.6.1.4.1.32473.1.1:web`, which a node alias can select on:

```shell
spire-server entry create -node -spiffeID spiffe://example.org/nodes/web \
    -selector x509pop:ext:oid:1.3.6.1.4.1.32473.1.1:web
```

Listed extensions may be marked critical. A critical extension listed in `extension_oids` is
treated as handled by the plugin only when it produces a selector. If its value is not a
supported string, or the selector would be longer than 255 characters, attestation fails with
an unhandled critical extension error. Critical extensions that are not listed always fail
verification.

These values are only as trustworthy as the CA's issuance policy. If the CA copies extensions
from the CSR, make sure the signing process validates them.

## Group Template

Specifying `group_template` provides a way of deriving a group value from the
attesting certificate, which is emitted as an `x509pop:group:<value>` node
selector. It works in both modes and is hydrated with the same values as the
[agent path template](#agent-path-template), except that `.SVIDPathTrimmed` is
only populated when `mode = "spiffe"`.

The main use for this is node aliasing. Rather than creating an entry per agent,
create a single node alias parented to the server and selected on the group,
then parent workload entries to the alias:

```bash
spire-server entry create \
    -node \
    -spiffeID spiffe://example.org/cluster/foo \
    -selector x509pop:group:cluster/foo/identity-exchange
```

The selector value comes from a template, and selector values are not otherwise
validated, so the `allowed_groups` list rather than the template is what bounds
which groups a node can claim. It is required for that reason.

```hcl
    group_template = "{{ .SVIDPathTrimmed }}"
    allowed_groups = ["cluster/foo/identity-exchange"]
```

Surrounding whitespace is trimmed from the rendered value before it is compared
against `allowed_groups`.

### When a group can not be derived

| Result                                  | Effect                                                          |
|-----------------------------------------|-----------------------------------------------------------------|
| A value that is not in `allowed_groups` | No group selector. Logged at debug level.                       |
| Empty output                            | No group selector. Logged at debug level.                       |
| The template fails to execute           | No group selector. Attestation still succeeds, logged at debug. |

Attestation never fails because of the group template. Execution failures in
particular are not fatal, since a template may legitimately not apply to every
certificate: referencing `.URISanSelectors.datacenter` fails on a certificate
without that URI SAN, and making that fatal would prevent such nodes from
attesting at all. Guard those cases in the template and the node simply gets no
group:

```hcl
    group_template = "{{ if hasKey .URISanSelectors \"datacenter\" }}{{ .URISanSelectors.datacenter }}{{ end }}"
```
