# QEMU device emulation MMIO/PIO callback memory corruption (generic)

> A whole class of guest→host escapes: a guest writes attacker-controlled values to an emulated device's MMIO/PIO registers, and the device's `MemoryRegionOps` read/write callback uses them (as an index, length, or offset) without bounds-checking, reading or writing outside a host buffer. CVE-2016-3710 (QEMU VGA) is the canonical example.

## Mechanism

!!! note
    Every emulated device registers a `MemoryRegion` whose `MemoryRegionOps.read` /
    `.write` callbacks fire when the guest touches that region — via memory-mapped I/O
    (MMIO) or, for the legacy I/O port space, programmed I/O (PIO `in`/`out`). These
    callbacks run in the **host** QEMU process and receive the guest-supplied
    `addr`/`value` directly. The isolation invariant is: **a device callback must treat
    every guest-written register value as untrusted and confine all resulting memory
    accesses to its own allocated host buffers.** The bug class appears when a callback
    uses a guest value as an array index, a copy length, or a base offset and then
    accesses a host buffer **without validating it against the buffer's bounds**. A
    single guest PIO/MMIO write then drives an out-of-bounds read (host info leak) or
    write (host memory corruption). Because the primitive executes with QEMU's host
    privileges, this class crosses the guest→host boundary and has yielded DoS, host
    memory disclosure, and arbitrary host code execution across many devices.

## Walkthrough

Public, patched exemplar: **CVE-2016-3710**, the QEMU VGA emulator OOB access
(Wei Xiao / Qinghao Tang; Red Hat write-up). Conceptual path only:

1. Guest (with the privilege to touch VGA registers) issues a PIO write selecting the
   VBE bank register, e.g. via `vbe_ioport_write_data()` with index
   `VBE_DISPI_INDEX_BANK`. The handler stores `s->bank_offset = val << 16` with no upper
   clamp against the 16 MB VGA RAM size.
2. The guest then performs an MMIO access to VGA memory. `vga_mem_writeb()` /
   `vga_mem_readb()` compute the target using the attacker-controlled `bank_offset`; a
   byte address is also promoted to a 32-bit (dword) access, pushing the computed
   pointer **beyond the 16 MB host VGA buffer**.
3. The out-of-bounds dword read/write lands in adjacent host heap — information leak,
   QEMU crash (DoS), or, with grooming, host code execution at QEMU privilege.

```c
/* representative shape of the bug (guest controls bank_offset) */
static void vga_mem_writeb(VGACommonState *s, hwaddr addr, uint32_t val) {
    addr += s->bank_offset;          /* unchecked, guest-influenced */
    ((uint32_t *)s->vram_ptr)[addr] = val;  /* OOB when addr exceeds vram size */
}
```

The fix bounds-checks the bank offset / access against the VGA RAM size so the callback
can no longer index past its buffer. The same pattern (validate guest register values
before indexing) is the upstream fix for the whole class.

??? example "Observable effect on an unpatched build"
    On an affected build, the crafted bank-register + MMIO sequence produces an ASan
    heap-buffer-overflow report inside `vga_mem_writeb`/`readb`, or a QEMU SIGSEGV. The
    Red Hat advisory notes it affects "all QEMU/KVM and Xen guests wherein the VGA
    emulator is enabled."

!!! warning
    Historical, fixed bug class (CVE-2016-3710 representative; analogous bugs exist in
    many devices — RTL8139, PCNET, NVMe, CXL mailbox, etc.). Only the disclosed structure
    is shown; no offsets, heap layout, or end-to-end host-RCE chain is provided.

## Detection

- Host-side ASan heap-buffer-overflow / OOB-read reports rooted in a device's
  `MemoryRegionOps` `.read`/`.write` callback, or QEMU SIGSEGV right after a guest
  PIO/MMIO register write.
- Audit device callbacks for guest values used as an index/length/offset into a host
  buffer without a bounds check against that buffer's size.
- Coverage-guided device fuzzing (QEMU `--fuzz`, `qtest` MMIO/PIO harnesses,
  HYPERPILL-style hardware-assisted fuzzing) drives this class systematically before
  deployment.

## Mitigation

- Keep QEMU current and apply per-device CVE fixes (e.g. CVE-2016-3710); each fix adds
  the missing bounds check in the affected callback.
- Disable / do not expose emulated devices the guest does not need (e.g. avoid the
  legacy VGA/NIC models where a paravirtual alternative exists) to shrink the
  MMIO/PIO callback attack surface.
- Run QEMU unprivileged under libvirt with sVirt/SELinux and seccomp so an OOB write in
  a device callback is contained to the sandboxed QEMU process rather than the host.

## References

- [Red Hat — CVE-2016-3710: QEMU VGA out-of-bounds memory access](https://access.redhat.com/blogs/766093/posts/2309211)
- [QEMU memory API (MemoryRegionOps / dispatch) developer docs](https://www.qemu.org/docs/master/devel/memory.html)
- Related: [address_space_map DMA reentrancy](qemu-address-space-map-dma-reentrancy-reentry-into-device.md), [RTL8139 device emulation overflow](qemu-rtl8139-network-device-emulation-overflow.md), [PCNET device emulation overflow](qemu-pcnet-network-device-emulation-overflow.md)
