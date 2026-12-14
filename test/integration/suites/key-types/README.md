# Key Types Suite

## Description

This suite checks that SPIRE works end to end with every key type that
`ca_key_type` (server), `agent_svid_key_type` (agent) and
`workload_x509_svid_key_type` (agent) accept.

It uses one SPIRE server and one SPIRE agent container, and goes through the
configurations one after the other, starting the server and the agent without
any state for each configuration:

* Every agent SVID key type, with a fixed CA and workload X509-SVID key type
* Every workload X509-SVID key type, with a fixed CA and agent SVID key type
* Every CA key type, with a fixed agent SVID and workload X509-SVID key type
* A few configurations where the three key types are of different families
* A change of the agent SVID and workload X509-SVID key type on an agent that
  has already attested

For each configuration, the suite checks that:

* The agent attests and the workload gets an X509-SVID and a JWT-SVID
* The X509 authority is a self-signed CA certificate for the trust domain
* The agent SVID and the workload X509-SVID chain up to the X509 authority and
  are for the expected SPIFFE ID
* The private key that the workload gets belongs to its X509-SVID
* The JWT-SVID verifies against the JWT authority in the trust bundle, has not
  expired, is for the expected SPIFFE ID and audience, and is also accepted by
  the agent through the Workload API
* The X509 authority, the agent SVID and the workload X509-SVID have a key of
  the configured type, and the JWT authority has a key of the configured JWT
  key type, or of the CA key type when `jwt_key_type` is not set
* The agent rotates its SVID into a key of the configured type and all of the
  above still holds afterwards (not checked in the workload X509-SVID and CA
  key type sweeps)

The SVIDs are validated and the key types are read with the `keytype` tool
under `setup/keytype`, so the suite does not depend on the ML-DSA support of
the `openssl` on the host.
