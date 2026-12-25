# Server plugin: NodeAttestor "tpm_devid"

*Must be used in conjunction with the [agent-side tpm_devid plugin](plugin_agent_nodeattestor_tpm_devid.md)*

The `tpm_devid` plugin attests nodes that own a TPM
and that have been provisioned with a DevID certificate through an out-of-band
mechanism.

## Prerequisites

The server must be configured with two trust bundles, both of which are
required:

- `devid_ca_path`: the CA certificate(s) that signed the agents' DevID (LDevID)
  certificates. These are the same CA certificates used during the out-of-band
  node provisioning process.
- `endorsement_ca_path`: the CA certificate(s) that signed the endorsement
  certificates presented by the agents. These are normally the TPM manufacturer
  CA certificates. For TPMs that cannot present a manufacturer certificate the
  server can verify, such as some virtual TPMs, the agent can be configured to
  present a certificate issued by a CA of your own, which must then be part of
  this bundle. See
  [Endorsement certificate from a file](plugin_agent_nodeattestor_tpm_devid.md#endorsement-certificate-from-a-file)
  for what that implies.

See the [TPM Deployment Walkthrough](tpm_deployment_walkthrough.md) for an
end-to-end overview including how nodes are provisioned.

## How It Works

The plugin issues two challenges to the agent:

1. A proof-of-possession challenge: This is required to verify the node is in
possession of the private key that corresponds to the DevID certificate.
Additionally, the server verifies that the DevID certificate is rooted to
a trusted set of CAs.

2. A proof-of-residency challenge: This is required to prove that the DevID
key pair was generated and resides in a TPM. Additionally, the server verifies
that the TPM is authentic by verifying that the endorsement certificate is
rooted to the trusted set of CAs in `endorsement_ca_path`, normally the TPM
manufacturer CAs.

Every CA in `endorsement_ca_path` is trusted to vouch for the endorsement key of
any agent, so the proof of residency is only as strong as the least strict CA in
that bundle.

The SPIFFE ID produced by the plugin is based on the certificate fingerprint,
where the fingerprint is defined as the SHA1 hash of the ASN.1 DER encoding of
the identity certificate.

The SPIFFE ID has the form:

```xml
spiffe://<trust_domain>/spire/agent/tpm_devid/<fingerprint>
```

| Configuration           | Description                                                                                                                                                                                       | Default |
|-------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------|
| `devid_ca_path`         | The path to the trusted CA certificate(s) on disk to use for DevID validation. The file must contain one or more PEM blocks forming the set of trusted root CA's for chain-of-trust verification. |         |
| `endorsement_ca_path`   | The path to the trusted endorsement CA certificate(s) on disk. The file must contain one or more PEM blocks forming the set of trusted endorsement CA's for chain-of-trust verification.          |         |

A sample configuration:

```hcl
    NodeAttestor "tpm_devid" {
        plugin_data {
            devid_ca_path = "/opt/spire/conf/server/devid-cacert.pem"
            endorsement_ca_path = "/opt/spire/conf/server/endorsement-cacert.pem"
        }
    }
```

## Selectors

| Selector                    | Example                                                           | Description                                                                              |
|-----------------------------|-------------------------------------------------------------------|------------------------------------------------------------------------------------------|
| Subject common name         | `tpm_devid:subject:cn:example.org`                                | The subject's common name.                                                               |
| Subject attribute           | `tpm_devid:subject:oid:2.5.4.5:server-123`                        | A nonempty string-valued subject attribute, identified by its numeric OID.               |
| Issuer common name          | `tpm_devid:issuer:cn:authority.org`                               | The issuer's common name.                                                                |
| SHA1 fingerprint            | `tpm_devid:fingerprint:9ba51e2643bea24e91d24bdec3a1aaf8e967b6e5`  | The SHA1 fingerprint as a hex string for each cert in the PoP chain, excluding the leaf. |

Subject attribute selectors have the form `tpm_devid:subject:oid:<OID>:<value>`.
They are emitted for standard and custom attributes in the verified DevID
certificate's subject, alongside the existing selectors. String values are
preserved exactly, including case and whitespace. Empty strings and non-string
values are ignored. Repeated attributes with distinct values produce separate
selectors; identical OID/value pairs produce only one.
OID selector values exceeding 255 characters (including `subject:oid:<OID>:`)
are skipped with a warning.

The trusted DevID issuer must validate subject attribute claims before
signing. Certificate validation and TPM proofs do not independently establish
the accuracy or uniqueness of those claims.

For example, the subject `serialNumber` attribute uses OID `2.5.4.5`, while the
common name uses `2.5.4.3`. The subject `serialNumber` is distinct from the
certificate's own serial number. The existing `subject:cn` selector is still
emitted, so existing common-name registrations continue to match.
