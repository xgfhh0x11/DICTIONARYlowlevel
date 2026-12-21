# bhyve VirtIO device models uninitialized iovec memory corruption (CVE-2021-29631)

> Several bhyve VirtIO device models ignore an error when fetching I/O descriptors and then operate on uninitialized I/O vectors — a guest-triggerable memory-corruption path in the host `bhyve` process.

## Mechanism

!!! note "Why the boundary breaks"
    A VirtIO device shares a **virtqueue** with the guest: the guest places
    chained descriptors in guest memory, and the host device model walks them
    to build an array of I/O vectors (`struct iovec`: base pointer + length) it
    will then read from / write to. The vulnerable models —
    `virtio-console`, `virtio-rnd`, `virtio-scsi`, `virtio-9p` — **failed to
    check the return value of the descriptor-fetch step**. A malicious guest can
    craft a virtqueue so that fetching fails; the model proceeds anyway and uses
    the `iovec` array **as if it were populated**, when in fact it holds
    uninitialized (stale stack/heap) pointers and lengths. The host then
    dereferences attacker-influenced garbage — the guest controls *whether* the
    error path is taken, which is enough to drive corruption inside the host
    `bhyve` process. The crossed invariant: *a device model must abort on a
    failed descriptor fetch, never continue on uninitialized state.*

## Walkthrough

Conceptual trigger path from FreeBSD-SA-21:13; illustrative only.

1. Host starts a guest with an affected VirtIO device, e.g. virtio-console:

   ```sh
   bhyve -s 0,hostbridge -s 4,virtio-console,port1=/dev/nmdm0A \
         -s 31,lpc -m 2G -c 2 vm0
   ```

2. The guest driver crafts a virtqueue whose descriptor chain causes the host
   model's descriptor-fetch helper to **return an error** (e.g., a malformed or
   overlong chain).

3. The model ignores the failure and walks an `iovec` array that was never
   filled in, performing reads/writes through uninitialized base/length fields
   → memory corruption in `bhyve`, crash, or potential code execution.

??? example "Advisory problem description"
    > "Certain VirtIO-based device models did not handle errors when fetching
    > I/O descriptors. Such errors could be triggered by a malicious guest ...
    > the device model code could be tricked into operating on uninitialized
    > I/O vectors, leading to memory corruption." — FreeBSD-SA-21:13.bhyve

## Detection

- **Host-side:** `bhyve` segfault/abort correlated with guest VirtIO activity;
  on instrumented builds, MSan/ASan reports use of uninitialized values or wild
  pointers in the virtqueue descriptor-handling routines.
- **Behavioral:** A guest deliberately submitting malformed/short-circuited
  virtqueue descriptor chains to force the error path is anomalous.

## Mitigation

- **Patch:** Apply FreeBSD-SA-21:13.bhyve (corrected 2021-08-24 for
  11.4-p13, 12.2-p10, 13.0-p4); the fix checks the descriptor-fetch return value
  and bails out instead of using uninitialized iovecs.
- **Defense in depth:** bhyve's Capsicum sandbox limits the post-corruption
  capability of the device-model process.

## References

- [FreeBSD-SA-21:13.bhyve](https://www.freebsd.org/security/advisories/FreeBSD-SA-21:13.bhyve.asc)
- [NVD — CVE-2021-29631](https://nvd.nist.gov/vuln/detail/CVE-2021-29631)
