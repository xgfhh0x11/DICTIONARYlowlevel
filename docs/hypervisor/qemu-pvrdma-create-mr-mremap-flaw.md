# QEMU PVRDMA CREATE_MR mremap flaw (CVE-2021-3582)

> A malicious guest issuing `PVRDMA_CMD_CREATE_MR` drives QEMU's `pvrdma_map_to_pdir()` to `mremap()` more pages than were originally allocated, walking the new mapping past the host buffer and corrupting/crashing the host QEMU process.

## Mechanism

!!! note
    PVRDMA (`hw/rdma/vmw/pvrdma`) is QEMU's paravirtual RDMA device. To register a
    memory region the guest submits a `PVRDMA_CMD_CREATE_MR` command; the host
    `create_mr()` path eventually calls `pvrdma_map_to_pdir()` to assemble one
    contiguous host mapping out of the guest-supplied **page directory / page table
    list**. It does this by `mremap()`-ing successive guest DMA chunks together, one
    per iteration, using a guest-controlled chunk count (`nchunks`).

    The isolation invariant is: **the number of chunks the device stitches together
    must never exceed `length / TARGET_PAGE_SIZE`** — i.e. the size the destination
    mapping was originally reserved for. The bug is that the loop trusts the guest's
    `nchunks` and keeps remapping without checking whether each new mapping stays
    inside the previously reserved region. When `nchunks` is larger than the region
    can hold, the repeated `mremap()` extends the working pointer **beyond the
    originally allocated host memory boundary**. Because all of this runs in the host
    QEMU process with host privileges, an out-of-bounds host access (DoS, and in
    principle host memory corruption) is reached straight from a guest command — a
    guest→host boundary crossing.

## Walkthrough

High-level, from the public Red Hat advisory and the upstream fix to
`hw/rdma/vmw/pvrdma_cmd.c`. Conceptual only:

1. Guest driver builds a memory-region registration: it lays out a page directory and
   page tables describing the buffer, and sets a chunk count that is **inconsistent
   with the stated region length** (`nchunks > length / TARGET_PAGE_SIZE`).
2. Guest submits `PVRDMA_CMD_CREATE_MR`. On the host, the command dispatcher routes to
   `create_mr()`, which calls `pvrdma_map_to_pdir()` to coalesce the chunks.
3. `pvrdma_map_to_pdir()` loops over the chunks calling `mremap()` to grow one
   contiguous mapping — but it does not verify the new mapping stays within the region
   reserved from `length`.

    ```c
    /* representative shape — host loops over guest-controlled chunk count */
    for (...; i < nchunks; i++) {           /* nchunks comes from the guest */
        host_virt = mremap(curr_page, TARGET_PAGE_SIZE,
                           TARGET_PAGE_SIZE, MREMAP_FIXED | MREMAP_MAYMOVE,
                           next_slot);       /* next_slot can run past the region */
    }
    ```

4. Once the iteration count exceeds what `length` reserved, the mapping target walks
   past the originally allocated boundary — an out-of-bounds host operation that
   crashes QEMU (availability impact) and, conceptually, can corrupt adjacent host
   state.

The upstream fix bounds the loop so the device never remaps more than the region
length allows, rejecting the malformed command instead of trusting `nchunks`.

??? example "Observable effect on an unpatched build"
    On a vulnerable build the crafted `CREATE_MR` produces a QEMU crash (SIGSEGV) or,
    under AddressSanitizer, an out-of-bounds report rooted in `pvrdma_map_to_pdir()`
    on the `mremap()`/page-coalescing path.

!!! warning
    Historical, fixed bug (CVE-2021-3582, part of the 2021 PVRDMA cluster that also
    includes CVE-2021-3607 and [CVE-2021-3608](qemu-pvrdma-reg-dsrhigh-uninit-pointer.md)).
    Only the disclosed structure is shown — no offsets, heap layout, or end-to-end
    host exploit.

## Detection

- QEMU SIGSEGV or ASan heap/OOB report whose backtrace includes `pvrdma_map_to_pdir`
  / `create_mr` shortly after a guest `PVRDMA_CMD_CREATE_MR`.
- Host logs / libvirt showing a QEMU domain crash correlated with PVRDMA command
  traffic from an untrusted guest.
- Audit/telemetry for guests that submit memory-region registrations whose chunk
  count is inconsistent with the declared region length.

## Mitigation

- Apply the upstream fix (QEMU ≥ 6.1.0 line; backported by distros) that bounds the
  `pvrdma_map_to_pdir()` remap loop against `length / TARGET_PAGE_SIZE`.
- Do not expose the PVRDMA device to untrusted guests; PVRDMA is rarely needed and is
  a large guest→host attack surface — omit it from the guest's device model where
  possible.
- Run QEMU unprivileged under libvirt with SELinux/sVirt and seccomp so an OOB access
  is contained to the sandboxed process rather than the host.

## References

- [Red Hat Bugzilla — CVE-2021-3582: pvrdma: unproperly mremap in pvrdma_map_to_pdir()](https://bugzilla.redhat.com/show_bug.cgi?id=1966266)
- [NVD — CVE-2021-3582](https://nvd.nist.gov/vuln/detail/CVE-2021-3582)
- [Ubuntu security — CVE-2021-3582](https://ubuntu.com/security/CVE-2021-3582)
- Related: [PVRDMA REG_DSRHIGH uninit pointer](qemu-pvrdma-reg-dsrhigh-uninit-pointer.md), [out-of-bounds write primitive](../primitive/out-of-bounds-write.md), [generic MMIO/PIO callback corruption](qemu-device-emulation-mmio-pio-callback-memory-corruption.md)
