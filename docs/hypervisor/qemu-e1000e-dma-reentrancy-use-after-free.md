# QEMU e1000e DMA reentrancy use-after-free

> A guest-to-host use-after-free (CVE-2023-3019) in QEMU's emulated Intel e1000e NIC where guest-programmed DMA re-enters the device's own MMIO/processing path (`e1000e_write_packet_to_guest`), freeing and reusing emulator state from within an in-progress operation.

## Mechanism

!!! note
    QEMU device models DMA to/from guest RAM via `address_space_*` helpers. The
    isolation invariant for a device emulator is that a DMA access targets *guest
    memory*, not the emulator's own MMIO registers. **DMA reentrancy** breaks that:
    the guest programs a device descriptor whose DMA address points back at the
    device's own MMIO region. When the emulator performs the DMA, the access is
    dispatched as an MMIO write that **re-enters** the device's register-write
    handler while an outer operation is still on the stack. In the e1000e the
    re-entered handler can advance/free state (descriptor ring, packet context) that
    the outer `e1000e_write_packet_to_guest()` frame still holds a pointer to, so the
    outer frame then dereferences freed memory — a heap use-after-free entirely under
    guest control. Because it corrupts the *host* QEMU process, it crosses the
    guest→host boundary: minimally a host DoS, potentially host code execution.

This is one instance of the broader QEMU DMA-reentrancy bug class; the upstream
mitigation is a per-MemoryRegion `mem_reentrancy_guard` flag that rejects a second
entry into a device's I/O dispatch while one is already active.

## Walkthrough

Public, already-disclosed/patched material (Red Hat/SUSE advisories, QEMU
reentrancy-guard work). Conceptual reproduction path only — no weaponized chain.

1. Guest brings up the e1000e and builds a transmit/receive descriptor whose DMA
   target address is set to the e1000e's **own MMIO BAR** instead of normal guest RAM.
2. The device processes the descriptor and issues a DMA write through
   `address_space_*`. Because the target is MMIO, the write is delivered to the
   e1000e register-write callback — **re-entering** the device while
   `e1000e_write_packet_to_guest()` (or a caller in the same chain) is mid-flight.
3. The re-entered path mutates/frees ring or packet state the outer frame still
   references; on return the outer frame uses the freed object → use-after-free.
4. With careful guest-side timing/grooming the freed slot can be reclaimed, turning
   the UAF into controlled host-process corruption.

!!! warning
    Historical, patched issue documented for the bug class. This entry stays
    conceptual: no host heap layout, offsets, or end-to-end escape are given.

The general guard that closes this class (illustrative shape):

??? example "Reentrancy guard concept (mem_reentrancy_guard)"
    ```c
    /* before dispatching an I/O access into a device region */
    if (mr->dev && mr->dev->mem_reentrancy_guard.engaged_in_io) {
        /* reject re-entry instead of recursing into the device */
        return MEMTX_ACCESS_ERROR;
    }
    mr->dev->mem_reentrancy_guard.engaged_in_io = true;
    /* ... perform access ... */
    mr->dev->mem_reentrancy_guard.engaged_in_io = false;
    ```

Expected observable on a vulnerable build: `qemu` crash / ASan use-after-free in the
e1000e path when a guest points device DMA at the device's own MMIO.

## Detection

- Host side: QEMU aborts / AddressSanitizer use-after-free reports in
  `e1000e_write_packet_to_guest` or adjacent e1000e DMA code; crashes correlated with
  guest NIC descriptor programming.
- Behavioral: a guest configuring NIC DMA descriptors whose target addresses fall
  inside device MMIO (rather than RAM) is anomalous for any legitimate driver.

## Mitigation

- Apply the QEMU fix for CVE-2023-3019 and run a build that includes the
  `mem_reentrancy_guard` device-reentrancy protection.
- Prefer virtio-net over emulated e1000e for untrusted guests to shrink this attack
  surface.
- Defense-in-depth: sandbox/deprivilege the QEMU process (seccomp, SELinux/sVirt) so a
  UAF is a contained crash rather than full host compromise.

## References

- linuxpatch — CVE-2023-3019 (e1000e DMA reentrancy UAF): https://linuxpatch.com/cve/CVE-2023-3019
- SUSE — CVE-2023-3019: https://www.suse.com/security/cve/CVE-2023-3019.html
