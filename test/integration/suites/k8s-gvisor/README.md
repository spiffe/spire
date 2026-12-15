# Kubernetes gVisor Suite

## Description

This suite sets up a Kubernetes cluster using [Kind](https://kind.sigs.k8s.io)
whose node runs [gVisor](https://gvisor.dev) as the `runsc` runtime handler, and
asserts that a workload running in a gVisor sandbox, as a non-root user, obtains
an X509-SVID from a SPIRE Agent running on the host:

* The workload reaches the agent's socket through its gofer (`host-uds=open`).
  The connection carries the workload's UID while the gofer process on the host
  runs as root. The agent tracks the caller by socket peer pidfd and runs with
  `allow_pidfd_uid_gid_mismatch = true` (see
  [#7272](https://github.com/spiffe/spire/issues/7272)).
* K8s workload attestation succeeds with `disable_container_selectors = true`
  and pod-level selectors.

The node kernel must support `SO_PEERPIDFD` (Linux 6.5 or later).
