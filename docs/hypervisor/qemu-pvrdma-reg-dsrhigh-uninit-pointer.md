# QEMU PVRDMA REG_DSRHIGH uninit pointer (CVE-2021-3608)

> A guest write to the `PVRDMA_REG_DSRHIGH` register drives QEMU through `pvrdma_ring_init()` with an improperly initialized `ring->pages` array, so an uninitialized pointer is later passed to `rdma_pci_dma_unmap()` — undefined behavior and a host crash.

## Mechanism

!!! note
    PVRDMA bootstraps via the **Device Shared Region (DSR)**: the guest publishes the
    DSR address by writing the low and high halves to the `PVRDMA_REG_DSRLOW` /
    `PVRDMA_REG_DSRHIGH` registers, which triggers the host to load the DSR and
    initialize its rings through `pvrdma_ring_init()`.

    The isolation invariant is: **a pointer is only safe to dereference or unmap after
    it has been successfully initialized.** The bug is that on the `REG_DSRHIGH` /
    DSR-load path the `ring->pages` array could be left improperly initialized; on the
    error/cleanup path that uninitialized pointer is then handed to
    `rdma_pci_dma_unmap()`. Acting on an
    [uninitialized pointer](../primitive/access-of-uninitialized-pointer.md) is
    undefined behavior — at minimum a QEMU crash (DoS), and unmapping/freeing a value
    the guest can influence is a more dangerous primitive than a plain NULL deref.
    Because it is reached directly from a guest register write and executes with host
    privileges, it crosses the guest→host boundary.

## Walkthrough

High-level, from the public Red Hat advisory and the upstream fix in
`hw/rdma/vmw/pvrdma_dev_ring.c`. Conceptual only:

1. Guest writes the DSR high address via the `PVRDMA_REG_DSRHIGH` MMIO register,
   prompting the host to load the DSR and initialize rings.
2. On the host, `pvrdma_ring_init()` sets up the ring but, on the unpatched path, can
   leave `ring->pages` improperly initialized (e.g. when a mapping step fails partway).
3. Subsequent cleanup walks `ring->pages` and calls `rdma_pci_dma_unmap()` on its
   entries — including the uninitialized slot.

    ```c
    /* representative shape — uninitialized ring->pages reaches unmap */
    for (i = 0; i < ring->max_elems; i++)
        rdma_pci_dma_unmap(dev, ring->pages[i], ...);  /* ring->pages[i] uninitialized */
    ```

4. The uninitialized pointer passed to the unmap routine produces undefined behavior:
   a QEMU crash (availability impact), or operations on an attacker-influenced value.

The upstream fix initializes `ring->pages` (and tightens the failure/cleanup path) so
no uninitialized pointer is ever passed to the DMA-unmap routine.

??? example "Observable effect on an unpatched build"
    On a vulnerable build the crafted DSR setup yields a QEMU crash, or under
    AddressSanitizer / MemorySanitizer a use-of-uninitialized-value or invalid-free
    report on the `pvrdma_ring_init` → `rdma_pci_dma_unmap` path.

!!! warning
    Historical, fixed bug (CVE-2021-3608, part of the 2021 PVRDMA cluster alongside
    [CVE-2021-3582](qemu-pvrdma-create-mr-mremap-flaw.md) and CVE-2021-3607). Only the
    disclosed structure is shown — no offsets or weaponized trigger.

## Detection

- QEMU SIGSEGV / invalid-free, or MSan/ASan uninitialized-value reports whose backtrace
  includes `pvrdma_ring_init` and `rdma_pci_dma_unmap`, right after a guest
  `PVRDMA_REG_DSRHIGH` write.
- Host/libvirt logs showing QEMU domain crashes correlated with PVRDMA DSR
  initialization from an untrusted guest.
- Audit for guests that repeatedly trigger DSR (re)initialization, especially with
  partially valid mappings designed to hit error paths.

## Mitigation

- Apply the upstream fix (QEMU ≥ 6.1.0; backported by distros) that initializes
  `ring->pages` so no uninitialized pointer reaches `rdma_pci_dma_unmap()`.
- Do not expose the PVRDMA device to untrusted guests — omit it from the device model
  where RDMA is not required.
- Run QEMU unprivileged under libvirt with SELinux/sVirt and seccomp; compile with
  hardening (e.g. trap-on-uninitialized tooling in CI) so this class is caught early.

## References

- [Red Hat Bugzilla — CVE-2021-3608: pvrdma uninitialized memory unmap in pvrdma_ring_init()](https://bugzilla.redhat.com/show_bug.cgi?id=1973383)
- [NVD — CVE-2021-3608](https://nvd.nist.gov/vuln/detail/CVE-2021-3608)
- [Ubuntu security — CVE-2021-3608](https://ubuntu.com/security/CVE-2021-3608)
- Related: [PVRDMA CREATE_MR mremap flaw](qemu-pvrdma-create-mr-mremap-flaw.md), [access of uninitialized pointer primitive](../primitive/access-of-uninitialized-pointer.md), [null-pointer dereference primitive](../primitive/null-pointer-dereference.md)
