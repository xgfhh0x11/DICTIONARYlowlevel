# QEMU virtio-net error-path memory leak (CVE-2022-26353)

> The fix for an earlier virtio-net use-after-free cached receive-queue elements in an array but forgot to detach them when receive hit an error path, leaking host DMA mappings and `VirtQueueElement` allocations — a guest-driven host memory exhaustion.

## Mechanism

!!! note "Why the boundary breaks"
    QEMU's virtio-net receive path (`virtio_net_receive_rcu` in
    `hw/net/virtio-net.c`) pops one or more descriptors from the RX virtqueue,
    maps the guest-supplied buffer addresses into the host address space, and
    copies the incoming frame into them. To repair the use-after-free of
    [CVE-2021-3748](qemu-virtio-net-num-buffers-use-after-free.md), the popped
    `VirtQueueElement` objects were cached in a local `elems[]` array and only
    unmapped/freed *after* the whole frame had been written. The regression: the
    cleanup loop ran only on the **success** path. When receive aborted early —
    an oversized frame, a bad header, or a mapping failure mid-way — the
    function returned without iterating `elems[]`, so each cached element's
    guest-to-host DMA mapping (`address_space_map` reference) and its heap
    allocation were **never released**. This is a *missing-release-of-resource*
    bug (CWE-772): the violated invariant is that **every object popped from a
    virtqueue must be returned via push or explicitly detached on every exit
    path, including error paths**. A guest that repeatedly forces the error
    branch leaks host memory and mapping table entries until the QEMU process is
    exhausted — denial of service, and a build-up of stale mappings that
    complicates other device state. It is a textbook example of how patching one
    memory-safety bug can introduce another if exit-path symmetry is not
    preserved. See [../primitive/memory-leak-oracle.md](../primitive/memory-leak-oracle.md)
    for the leak primitive and [../primitive/use-after-free.md](../primitive/use-after-free.md)
    for the bug this patch was trying to close.

## Walkthrough

Conceptual reconstruction from the upstream commit and Red Hat advisory; logical
steps only.

1. A malicious guest drives the virtio-net RX virtqueue and arranges a frame
   whose buffer descriptors point partly into a **non-direct-access** region, so
   QEMU caches multiple `VirtQueueElement`s in `elems[]` before copying.
2. The guest causes an early error in `virtio_net_receive_rcu` (e.g. a header or
   length condition that returns before the success-path cleanup).
3. The cached elements are left mapped and allocated. Repeating this thousands of
   times leaks host DMA mappings and memory, exhausting the QEMU process.

??? example "Root-cause and fix fragment"
    The repaired error path detaches every cached element instead of leaking it:

    ```c
    /* on error, release everything popped so far */
    for (j = 0; j < i; j++) {
        virtqueue_detach_element(q->rx_vq, elems[j], lens[j]);
        g_free(elems[j]);
    }
    ```

    > "This flaw was inadvertently introduced with the fix for CVE-2021-3748,
    > which forgot to unmap the cached virtqueue elements on error, leading to
    > memory leakage and other unexpected results." — NVD CVE-2022-26353

## Detection

- **Host memory growth:** A steadily climbing RSS of the QEMU process correlated
  with virtio-net RX activity from one guest, with no corresponding guest
  workload, is the primary signal (cgroup `memory.current`, `/proc/<pid>/status`).
- **Mapping/table pressure:** Growth in the number of active address-space
  mappings or `VirtQueueElement` allocations visible under a leak detector
  (Valgrind/ASan) on a test build.
- **Telemetry:** Repeated entry into the virtio-net receive error branch, or a
  guest deliberately presenting malformed RX descriptors, is anomalous and can
  be surfaced by device-model tracing (`trace-event` on the receive path).

## Mitigation

- **Patch:** Apply the upstream fix `abe300d9` ("virtio-net: fix map leaking on
  error during receive") shipped in QEMU 6.2 stable and vendor errata
  (RHSA-2022:5263 and equivalents).
- **Resource caps:** Run QEMU under a cgroup `memory.max` so a leak DoSes only
  the offending VM rather than the host; pair with OOM-kill alerting.
- **Sandboxing:** Use `-sandbox on` (seccomp) and svirt/AppArmor confinement to
  contain a compromised QEMU; these do not stop the leak but limit blast radius.
- **Defense in depth:** Treat any memory-safety patch that introduces caching as
  requiring exit-path review — every popped virtqueue element must be released on
  all returns.

## References

- [NVD — CVE-2022-26353](https://nvd.nist.gov/vuln/detail/CVE-2022-26353)
- [QEMU commit abe300d9 — "virtio-net: fix map leaking on error during receive"](https://gitlab.com/qemu-project/qemu/-/commit/abe300d9d894f7138e1af7c8e9c88c04bfe98b37)
- [Red Hat Bugzilla #2063197](https://bugzilla.redhat.com/show_bug.cgi?id=2063197)
- [Red Hat Advisory RHSA-2022:5263](https://access.redhat.com/errata/RHSA-2022:5263)
