# QEMU PVRDMA page-table OOB read DoS (CVE-2023-1544)

> A crafted PVRDMA guest driver reports more ring page-table entries than one page table can hold; QEMU's `pvrdma_ring_next_elem_read()` then reads ring descriptors out of bounds, crashing the host process (DoS).

## Mechanism

!!! note
    PVRDMA exposes completion-queue (CQ) and async-event channels to the guest as
    **rings of descriptors**. The guest allocates and initializes the backing page
    tables and tells the device how many page-table entries (pages) make up each ring.
    On the host side, `pvrdma_ring_next_elem_read()` walks these pages to fetch the
    next ring element.

    The isolation invariant is: **the page-table entry count the guest reports must not
    exceed what a single page table can address** — the device has to verify that the
    number of entries fits the one-page-table size before indexing the ring. The bug is
    that the device trusted the guest-supplied count. By allocating and initializing a
    huge number of page tables and reporting an entry count beyond the legitimate
    bound, a malicious or buggy guest makes the host ring walk index past the mapped
    page-table memory, producing an **out-of-bounds read** in the host QEMU process.
    Because the read executes with host privileges and on attacker-influenced
    addresses, it crosses the guest→host boundary; the disclosed impact is a host
    crash / denial of service.

## Walkthrough

High-level, from the public Red Hat advisory and the upstream hardening commit
("hw/pvrdma: Protect against buggy or malicious guest driver"). Conceptual only:

1. Guest driver allocates and initializes an excessive number of page tables intended
   to back the CQ / async-event ring of descriptors.
2. Guest programs the ring so the **reported number of page-table entries exceeds one
   page table's capacity**, a value the unpatched device does not validate.
3. The host services ring activity; `pvrdma_ring_next_elem_read()` advances through the
   page-table-backed ring to read the next element using the guest-supplied count.

    ```c
    /* representative shape — host indexes the ring by a guest-reported count */
    void *e = pvrdma_ring_next_elem_read(ring);  /* count not bounded to one
                                                    page table size -> OOB read */
    ```

4. With the count beyond the page-table bound, the read lands outside the mapped
   region — an out-of-bounds host read that crashes QEMU (availability impact) and
   could disclose adjacent host memory contents.

The upstream fix adds explicit checks so the device rejects page-table entry counts
that exceed what a page table can hold before using them to walk the ring.

??? example "Observable effect on an unpatched build"
    On a vulnerable build the crafted ring configuration yields a QEMU crash, or under
    AddressSanitizer an out-of-bounds-read report rooted in
    `pvrdma_ring_next_elem_read()`.

!!! warning
    Historical, fixed bug (CVE-2023-1544; fixed in the QEMU 7.2.x / 8.x line). Only the
    disclosed structure is shown — no offsets, heap layout, or weaponized trigger.

## Detection

- QEMU SIGSEGV or ASan OOB-read report whose backtrace includes
  `pvrdma_ring_next_elem_read` after PVRDMA ring/CQ activity from an untrusted guest.
- Host/libvirt logs showing repeated QEMU domain crashes correlated with PVRDMA
  traffic; anomalous guests that initialize unusually large numbers of page tables for
  a ring.
- Telemetry for guests whose reported ring page-table-entry count is inconsistent with
  a single page table's capacity.

## Mitigation

- Apply the upstream fix (QEMU ≥ 7.2.7 / 8.2.0; backported by distros) that validates
  the page-table entry count against the page-table size before walking the ring.
- Do not expose the PVRDMA device to untrusted guests — omit it from the device model
  where RDMA is not required, shrinking the guest→host surface.
- Run QEMU unprivileged under libvirt with SELinux/sVirt and seccomp so an OOB read is
  contained to the sandboxed process.

## References

- [Red Hat Bugzilla — CVE-2023-1544: pvrdma OOB read in pvrdma_ring_next_elem_read()](https://bugzilla.redhat.com/show_bug.cgi?id=2180364)
- [QEMU commits — hw/pvrdma: Protect against buggy or malicious guest driver](https://www.mail-archive.com/qemu-commits@nongnu.org/msg10492.html)
- [Debian security tracker — CVE-2023-1544](https://security-tracker.debian.org/tracker/CVE-2023-1544)
- Related: [PVRDMA shared-buffer use-after-free](qemu-pvrdma-shared-buffer-use-after-free.md), [memory disclosure / information leak primitive](../primitive/information-leak-memory-disclosure.md)
