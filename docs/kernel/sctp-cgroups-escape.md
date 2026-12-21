# SCTP cgroups escape (CVE-2019-3874)

> SCTP socket-buffer memory is not charged to the memory cgroup, so a containerized process can allocate kernel memory beyond its cgroup limit and exhaust the host.

## Mechanism

The memory cgroup controller bounds how much kernel and user memory a group of tasks may consume. For that to hold, every significant allocation a task can drive must be *accounted* (charged) to its cgroup. SCTP socket buffers were a gap in that accounting.

!!! note
    When a process sends or queues data over an **SCTP** socket (IP protocol 132), the kernel allocates socket buffers, but those allocations are **not accounted by the cgroups subsystem**. A task inside a memory-limited cgroup can therefore drive arbitrarily large SCTP socket-buffer allocations that never count against `memory.limit_in_bytes`, escaping the isolation boundary and exhausting host RAM — a denial-of-service.

The bug is an *accounting* gap, not a memory-corruption flaw: there is no privilege escalation, only resource-isolation bypass (CVSS ~5.3).

## Walkthrough

The escape is reachable from a container whose process can open SCTP sockets (typically running as root inside the namespace):

```c
// Inside a memory-cgroup-limited container.
int s = socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);  // proto 132
// Establish an association and queue large amounts of unsent/unacked data so
// the kernel grows SCTP socket buffers that are never charged to the cgroup.
```

Expected result: the container's resident kernel memory grows past its cgroup `memory.limit_in_bytes` without the cgroup ever reporting the usage, eventually pressuring or OOM-ing the host.

## Detection

Watch for SCTP socket creation/binding from inside containers — e.g. a Falco/eBPF rule matching `socket()`/`bind()` with protocol number **132** in container contexts, plus host memory pressure that does not correspond to any cgroup's reported usage.

## Mitigation

- Apply the fixed kernel (Red Hat shipped the fix in **RHSA-2019:3517**; the accounting gap was closed upstream so SCTP socket-buffer memory is charged to the cgroup).
- Where no patch is available: **blacklist/disable the SCTP module** so the protocol cannot be used (requires reboot), or use **SELinux** policy to forbid non-root SCTP socket creation.

## References

- [Red Hat Bugzilla 1686373 — CVE-2019-3874](https://bugzilla.redhat.com/show_bug.cgi?id=1686373)
- [Detecting and preventing cgroups escape via SCTP — CVE-2019-3874 (Sysdig)](https://www.sysdig.com/blog/detecting-and-preventing-cgroups-escape-via-sctp-cve-2019-3874)
