# SCTP info disclosure / OOB (CVE-2019-3874)

> SCTP socket buffers in the Linux kernel were not charged to the memory cgroup controller, letting a process allocate kernel memory outside its cgroup limit — a memory-pressure / denial-of-service and cgroup-isolation-escape issue.

!!! note "Scope caveat"
    Despite the "info disclosure / OOB" alias, the authoritative Red Hat / NVD description
    of CVE-2019-3874 is **not** a clean information leak. It is a **memory accounting**
    flaw: SCTP socket-buffer memory is not accounted by cgroups, enabling resource
    exhaustion / DoS and an escape from cgroup memory isolation. This note describes the
    bug as the primary sources actually characterize it.

## Mechanism

!!! note
    The Linux memory cgroup ("memcg") controller is supposed to bound the kernel memory a
    process or container can pin via socket buffers. SCTP's transmit and receive paths
    allocated socket-buffer memory **without** going through memcg accounting. The invariant
    that breaks: "all socket-buffer memory a process pins is charged to its cgroup." Because
    SCTP skipped that charge, a userspace application (including an unprivileged user who can
    `bind()` an SCTP socket) could grow kernel `sk_buff`/socket-buffer memory beyond the
    cgroup's configured limit.

    In containerized / Kubernetes environments this is a cgroup *escape* for memory: a pod
    constrained by a memory limit can drive the host into memory pressure and out-of-memory
    conditions using SCTP buffers, a denial of service against the node and other tenants.

## Walkthrough

The flaw is exercised simply by using SCTP sockets to allocate buffer memory that the
cgroup controller does not see:

```text
1. From inside a memcg-limited context (e.g. a container), create an SCTP socket:
       socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP)   // or SOCK_SEQPACKET
2. Drive traffic / queue data so the kernel allocates SCTP socket buffers
       (tx and rx paths) -> these allocations are NOT charged to the cgroup
3. The process exceeds its memory.limit_in_bytes via uncharged kernel buffers,
   creating host-wide memory pressure -> DoS / cgroup isolation broken
```

```bash
# defensive check: is SCTP loadable/available on this host?
modprobe -n -v sctp        # show whether the module would load
lsmod | grep -i sctp       # is it currently loaded?
```

!!! warning
    This is a resource-exhaustion / isolation bug. It does not, by itself, give arbitrary
    read of other processes' memory; treat "info disclosure" framing with caution and rely
    on the memory-accounting description.

## Detection

- Containers/pods reaching memory pressure or OOM while their reported cgroup usage stays
  *under* the configured limit is a strong signal of uncharged SCTP buffers.
- Unexpected SCTP socket creation by container workloads that do not legitimately use SCTP.

## Mitigation

- **Fix:** the kernel patches add memory accounting to SCTP:
  - `sctp: implement memory accounting on tx path`
  - `sctp: implement memory accounting on rx path`
- Red Hat shipped fixes via RHSA-2019:3517 (and related errata); Fedora picked it up in
  5.2-based rebases. Affected branches include 3.10.x and 4.18.x.
- **Operational mitigation:** blacklist the `sctp` (and typically `dccp`) kernel modules
  where SCTP is not needed; SELinux can also prevent non-root SCTP socket binding.

```bash
# disable the module on hosts that don't need SCTP
echo "install sctp /bin/true" | sudo tee /etc/modprobe.d/disable-sctp.conf
```

## References

- [Red Hat Bugzilla 1686373 — CVE-2019-3874 SCTP socket buffer memory leak leading to DoS](https://bugzilla.redhat.com/show_bug.cgi?id=1686373)
- [Detecting and preventing cgroups escape via SCTP — CVE-2019-3874 (Sysdig)](https://www.sysdig.com/blog/detecting-and-preventing-cgroups-escape-via-sctp-cve-2019-3874)
