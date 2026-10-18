# PPL (Page Protection Layer)

> PPL is a "kernel inside the kernel" in XNU that uses APRR to keep page tables and page-table-editing code unreachable to ordinary kernel execution, so an attacker with kernel read/write/execute still cannot rewrite page tables or process code.

## Mechanism

!!! note "Why the boundary holds"
    Once an attacker has kernel **read/write/execute**, the high-value next step is to
    edit **page tables** — remap protected memory writable, or map attacker code as
    executable. **PPL** removes that capability from the ordinary kernel. It builds on
    [APRR](aprr.md) (and depends on [CTRR/KTRR](ctrr.md)) to create a more-privileged
    sub-domain inside EL1.

    During normal kernel execution, APRR forces page tables and their metadata to be
    **read-only**, and the code that edits page tables to be **non-executable**. The
    *only* way to modify a page table is to enter PPL by invoking a **PPL routine** — an
    entry point analogous to a syscall from XNU into the even-more-privileged PPL, which
    flips the APRR permissions, performs the vetted edit, and exits. The boundary holds
    because the set of code that can touch page tables is reduced to a small, audited set
    of PPL routines; raw kernel R/W can read page tables but cannot *write* them, and raw
    kernel execution cannot reach the page-table-editing instructions. This protects
    process code integrity and the page-table invariant even after full kernel compromise.

## Walkthrough

High-level, conceptual (from Project Zero's PPL research):

1. **Lock down outside PPL.** APRR marks page tables read-only and PPL code
   non-executable for normal EL1.
2. **Mediated entry.** All page-table changes flow through narrow PPL routines
   (`pmap_enter`, `pmap_remove_options`, …), which transition into PPL, validate
   arguments, edit, and return.
3. **Attacker with kernel R/W** tries to map a page executable or make protected memory
   writable — but the direct write is rejected (read-only), and the editing code is
   unreachable.
4. **Bypass classes (public).** Researchers probed physical-mapping primitives, DART
   (coprocessor) redirection, and clock-gating — and found **PPL-routine argument
   confusion**: a routine (e.g. `pmap_remove_options_internal`) that mis-handled a
   virtual range crossing a translation-table boundary, producing a disagreement
   between invalidated TLB entries and removed TTEs — leaving **stale TLB entries** for
   pages later repurposed as page tables, i.e. a logic bug *inside* the trusted routines
   rather than a break of the APRR wall.

??? example "Conceptual entry shape only"
    ```
    /* XNU wants to edit a PTE */
    ppl_dispatch(PMAP_ENTER, args)   /* trap into PPL */
       -> validate(args); APRR_unlock(); write_pte(); APRR_lock(); return
    ```
    Illustrative only — no offsets, dispatch indices, or exploit primitives.

!!! warning
    PPL guards **page-table and code integrity**, not all kernel state. Bypasses have
    come from **bugs in PPL routines** (argument/range confusion, TLB/TTE desync) and
    from peripherals (DMA/coprocessor) reaching memory outside the CPU's APRR view. Apple
    has since moved page-table protection toward hardware-enforced SPTM/TXM on newer SoCs.

## Detection

- On managed Apple platforms protection is **preventive/hardware-assisted**; defenders
  rely on Apple's secure-boot and integrity attestation rather than host telemetry.
- **Kernel panics in PPL routines**, page-table-integrity faults, or unexpected
  PPL-violation aborts are strong tamper signals.
- Exploit attempts often require unusual page-table allocation timing and multi-threaded
  TLB-stale races — patterns worth flagging where observable.

## Mitigation

- PPL itself is the mitigation: keep devices on supported hardware and current
  iOS/macOS, where page-table edits are confined to audited PPL routines.
- Apply Apple security updates promptly to close PPL-routine logic bugs (argument/range
  confusion, TLB desync).
- Combine with [CTRR](ctrr.md) (locked kernel text), [APRR](aprr.md), and
  [Pointer Authentication](pointer-authentication.md) as defense-in-depth.
- **Known-bypass caveat:** PPL's wall is sound, but a bug in a PPL routine or a peripheral
  with an independent memory view can still subvert the page-table invariant — the reason
  Apple migrated to a hardware monitor (SPTM/TXM) on later SoCs.

## References

- [Project Zero — The core of Apple is PPL: Breaking the XNU kernel's kernel](https://projectzero.google/2020/07/the-core-of-apple-is-ppl-breaking-xnu.html)
- [Siguza — APRR](https://siguza.github.io/APRR/)
