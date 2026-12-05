# Workload attestation for gVisor workloads

This page describes how a workload running in a [gVisor](https://gvisor.dev) sandbox
(for example a Kubernetes pod with a `runsc` RuntimeClass) obtains an identity from a
SPIRE Agent running on the host, and what that identity can and cannot tell apart.

## How a gVisor workload reaches the agent

gVisor implements the Linux system call interface in user space. A workload inside the
sandbox never talks to the host kernel directly: when it connects to a Unix domain socket
on a host-mounted path, the connection is made on its behalf by the container's
**gofer**, a host process started by `runsc`.

As a result, the SPIRE Agent sees the gofer as the caller:

- The PID reported for the connection is the gofer's host PID.
- The UID and GID reported by `SO_PEERCRED` are the workload's in-sandbox UID and GID:
  the gofer switches credentials on the connecting thread before calling `connect()`.
  The gofer process itself keeps running as its own host user (usually root), so
  `/proc/<pid>` shows a different owner than the one recorded for the connection.
- Every host-visible process of the pod lives in the cgroup of the pod's sandbox (pause)
  container, not in a workload container's cgroup.

## Requirements

1. **Connections to host sockets must be allowed.** `runsc` refuses `connect()` to host
   Unix sockets unless `--host-uds` is `open` or `all`. Set it in the `runsc` configuration
   for the runtime handler, or per pod with the annotation
   `dev.gvisor.flag.host-uds: "open"` where the container runtime passes `dev.gvisor.*`
   annotations through to `runsc` and `runsc` accepts flag overrides. `open` only allows
   connecting to sockets that already exist on the host; it does not let the sandbox
   create host sockets.

2. **The Workload API socket must be mounted into the pod**, with a `hostPath` volume or
   with the [SPIFFE CSI driver](https://github.com/spiffe/spiffe-csi). Some managed gVisor
   offerings refuse `hostPath` volumes in sandboxed pods but accept CSI ephemeral volumes.

3. **The agent must track the caller by pidfd and skip the owner check.** On a
   host that supports `SO_PEERPIDFD` (Linux 6.5 or later), set
   `allow_pidfd_uid_gid_mismatch = true` in the agent configuration (see
   [Workload peer UID/GID checks](spire_agent.md#workload-peer-uidgid-checks)).
   The connection then stays bound to the gofer that made it, and the agent
   accepts that the gofer's `/proc/<pid>` owner differs from the credentials
   recorded for the connection. Without the option, or on older kernels,
   connections made through a gofer are rejected with
   `process uid ... does not match original caller ...`.

   The option applies to every workload that uses the agent's public socket, and
   it is unsafe with the `unix` workload attestor or any attestor that derives
   user or group selectors from the caller's current credentials.

## Kubernetes workload attestor

Because the gofer runs in the pod's sandbox cgroup, the container ID the attestor reads
from `/proc/<pid>/cgroup` is the sandbox container's, which is not listed in the pod's
container statuses. Set `disable_container_selectors = true` so that attestation
completes with pod-level selectors:

```hcl
WorkloadAttestor "k8s" {
  plugin_data {
    disable_container_selectors = true
  }
}
```

Security considerations:

- With container selectors disabled, the attestor produces the same selectors for every
  container of a pod. **Any container in a gVisor pod can obtain every identity that is
  registered for that pod.** Register gVisor workloads with pod-level selectors (for
  example `k8s:ns` and `k8s:sa`) and do not place workloads that need distinct
  identities in the same pod.
- `disable_container_selectors` applies to every pod attested by that agent, including
  pods that do not use gVisor. On nodes that also run ordinary containers, entries that
  rely on `k8s:container-name` or `k8s:container-image` selectors stop matching.

## Unix workload attestor

The `unix` attestor reads the caller's process from `/proc`. For a gVisor workload that
process is the gofer, so the `unix:uid`, `unix:gid`, `unix:path` and related selectors
describe the gofer (for example `unix:uid:0` and the `runsc` binary), not the workload.
Do not use `unix` selectors to register gVisor workloads.
