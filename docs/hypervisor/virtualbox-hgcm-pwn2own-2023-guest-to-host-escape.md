# VirtualBox HGCM Pwn2Own 2023 guest-to-host escape

> The Pwn2Own Vancouver 2023 VirtualBox escape (CVE-2023-21987 + CVE-2023-21991): an OOB read in the emulated VGA and an OOB write in the emulated TPM, combined with HGCM-object heap grooming to leak host addresses and hijack control flow.

## Mechanism

!!! note
    HGCM (Host-Guest Communication Manager) lets the guest call host services
    (shared clipboard/folders, drag-and-drop, etc.) by posting `HGCMMsgCall`
    messages via I/O ports. The isolation invariant is that each emulated device's
    MMIO handlers bound guest-controlled offsets to their backing buffers. This chain
    breaks the invariant in two devices and uses HGCM only for **heap grooming**:
    `HGCMMsgCall` objects are sprayed on the host heap and their `m_pNext`/`m_pPrev`
    doubly-linked-list pointers plus vtable leak heap and image addresses once an
    out-of-bounds read can see them. Two device bugs supply the read and the write,
    together yielding host code execution that crosses the guest→host boundary.

## Walkthrough

Public reference: Qrious Secure "Analysis of VirtualBox CVE-2023-21987 and
CVE-2023-21991" (VirtualBox 7.0.6 at the event). Conceptual, already-patched chain:

1. **OOB read — CVE-2023-21991 (VGA):** in `DevVGA.cpp` `vga_mem_readb()`, a bounds
   check validates `addr` but indexes a 32-bit framebuffer array
   (`((uint32_t*)pbVgaFrameBufferR3)[addr]`), reading well past the backing buffer
   (~1.5 MB beyond), enabling a host heap read primitive.
2. **OOB write — CVE-2023-21987 (TPM):** in `DevTpm.cpp` (`tpmMmioRead`/
   `tpmMmioFifoRead`) a `memcpy(pu64, &abCmdResp[offCmdResp], cb)` into a small stack
   slot lacks validation of `cb` against the destination size, overflowing the stack
   and overwriting a return address.
3. **Heap grooming + leaks:** spray 64+ `HGCMMsgCall` objects; use the OOB read to
   locate them by vtable pattern, correlate `m_pNext`/`m_pPrev` to compute offsets,
   recover the heap `_HEAP->Encoding` key and walk `_HEAP_ENTRY` sizes to reliably
   place objects.
4. **Code execution:** with leaked host addresses, build a ROP chain and trigger the
   TPM stack overflow to overwrite the saved return address, executing host code.

!!! warning
    Public, patched chain documented for the bug class. Exact spray counts, offsets,
    and the ROP chain are omitted; this is the conceptual path.

## Detection

- Host side: VM-process crashes correlated with TPM/VGA MMIO and bursts of HGCM
  service calls; ASAN builds flag the OOB read in `vga_mem_readb` and OOB write in the
  TPM FIFO read path.
- Behavioral: large counts of `HGCMMsgCall` allocations plus out-of-range VGA/TPM MMIO
  offsets are anomalous for normal guest use.

## Mitigation

- Apply Oracle's April 2023 CPU fixes (VirtualBox < 6.1.44 / < 7.0.8) for
  CVE-2023-21987 and CVE-2023-21991.
- Disable emulated TPM and advanced VGA/SVGA features for guests that do not need
  them, shrinking the device attack surface.
- Defense-in-depth: sandbox/deprivilege the VM process so host-process compromise is
  contained.

## References

- Qrious Secure, "Analysis of VirtualBox CVE-2023-21987 and CVE-2023-21991": https://qriousec.github.io/post/vbox-pwn2own-2023/
- NVD — CVE-2023-21991: https://nvd.nist.gov/vuln/detail/CVE-2023-21991
