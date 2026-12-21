# Xen failsafe callback stack overlap (CVE-2017-8905)

> When delivering the failsafe callback to a 64-bit PV guest, Xen's stack-range check did not account for four extra saved-segment slots, letting a guest cause writes past the intended page and corrupt memory it does not own.

## Mechanism

!!! note "Bug class / invariant"
    To return into a 64-bit PV guest's failsafe callback, Xen pushes the saved
    segment registers (DS, ES, FS, GS) — **four extra stack slots** beyond the
    normal exception frame. The address-range validation that ensures the target
    guest stack region is acceptable **omitted those four slots** from its bounds
    computation. The invariant violated is that **all bytes Xen writes to a guest
    stack frame must fall within the validated, guest-owned range**. On hosts with
    physical memory extending to specific boundaries (≈3.5 TB / 5 TB), the write
    can spill into a physical page not belonging to the guest, enabling
    corruption, crash, info disclosure, or privilege escalation.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-215.

1. A 64-bit PV guest arranges conditions that drive Xen into the failsafe-callback
   return path with a carefully chosen stack pointer near a validated boundary.
2. Xen validates the frame size *without* the four extra segment slots.
3. The actual push of DS/ES/FS/GS writes past the validated range, into a page
   outside the guest, corrupting host-relevant memory.

## Detection

- Frequent failsafe-callback / segment-reload faults from a PV guest.
- Host memory corruption or crashes on large-memory hosts tied to one PV domain.

## Mitigation

- **Apply the XSA-215 patch** (Xen 4.5.x/4.6.x; 4.7+ already correct) which
  includes the four extra slots in the range check.
- Mitigation: run only HVM or 32-bit PV guests (only 64-bit PV is affected).

## References

- [Xen Security Advisory XSA-215](https://xenbits.xen.org/xsa/advisory-215.html)
- [NVD: CVE-2017-8905](https://nvd.nist.gov/vuln/detail/CVE-2017-8905)
