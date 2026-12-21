# EPT violation handling

> The hypervisor's VM-exit path that fires when a guest access violates the host-owned Read/Write/Execute permission bits in second-level (EPT) translation — the dispatch point every SLAT-based stealth, introspection, and integrity primitive is built on.

## Mechanism

!!! note
    With Extended Page Tables (EPT) the CPU performs a *second* translation:
    guest-physical addresses (GPA) are walked through host-owned EPT paging
    structures down to an EPT leaf entry that carries independent **Read (bit 0)**,
    **Write (bit 1)** and **Execute (bit 2)** permission bits over the backing host
    frame. The guest cannot see or change these bits. When a guest access is *not*
    permitted by the EPT leaf — a data read of an R=0 page, a write of a W=0 page, or
    an instruction fetch of an X=0 page — the CPU does **not** deliver a guest
    `#PF`; instead it takes a **VM exit** with basic exit reason "EPT violation".

The reason this is a clean isolation primitive is that the permission bits enforced
here belong to the host's translation layer, not the guest's. The guest's own page
tables can mark a page present, writable and executable, and the access still traps
if the EPT layer disallows it — and it traps *transparently*, without the guest
observing a fault. That asymmetry is exactly what makes EPT the substrate for
[stealth hooking](ept-based-stealth-hooking.md), [EPT splits](ept-split.md), and
introspection: the host can revoke a permission to be notified of an access without
the guest ever learning the page is special.

On the exit, the **Exit Qualification** field encodes *why* the violation occurred:

- **Bit 0** — the access was a *data read*.
- **Bit 1** — the access was a *data write*.
- **Bit 2** — the access was an *instruction fetch* (execute).
- **Bits 3–5** — the EPT leaf's current R/W/X permissions for the GPA.
- **Bit 7** — set if the faulting GPA is the translation of a *guest-linear*
  address (i.e. a normal data/code access) rather than a paging-structure access.
- **Bit 8** — guest-linear-address validity (whether a GVA was involved at all).

The faulting guest-physical address itself is read from the VMCS
`GUEST_PHYSICAL_ADDRESS` field; when bit 7/8 indicate a valid GVA, `GUEST_LINEAR_ADDRESS`
is also populated. A related-but-distinct exit, the **EPT misconfiguration**, fires
when the EPT entry itself is malformed (reserved bits, W-without-R, etc.) — that is a
configuration error, not an access-permission event.

## Walkthrough

Representative handler skeleton (conceptual, based on Hypervisor-From-Scratch /
HyperDbg style code):

```c
case EXIT_REASON_EPT_VIOLATION: {
    u64 gpa, qual;
    __vmx_vmread(GUEST_PHYSICAL_ADDRESS, &gpa);
    __vmx_vmread(EXIT_QUALIFICATION, &qual);

    bool read    = qual & (1 << 0);
    bool write   = qual & (1 << 1);
    bool execute = qual & (1 << 2);

    pEptEntry entry = EptGetPml1Entry(gpa);   // locate the leaf for this GPA

    if (execute && entry->ExecuteAccess == 0) {
        // e.g. monitored code page: grant X, then re-run the faulting insn
        entry->ExecuteAccess = 1;
        InveptSingleContext();                // flush cached EPT translations
        // do NOT advance guest RIP — let the instruction retire normally
    }
    // ... read/write cases handled symmetrically ...
    break;
}
```

Two details are load-bearing:

1. **RIP is not advanced.** Unlike most VM exits, the faulting instruction has not
   retired; the handler relaxes the offending permission (or swaps the page) and
   returns so the same instruction re-executes and now succeeds.
2. **INVEPT.** Because the CPU caches GPA→HPA translations (and their permissions),
   changing an EPT entry without an `INVEPT` may leave a stale cached mapping. The
   handler invalidates the EPT context after editing an entry.

!!! warning
    Granting a permission permanently defeats the monitor. Stealth primitives instead
    grant the permission *only for one instruction* and then re-revoke it — typically
    by arming the **Monitor Trap Flag (MTF)** so a VM exit fires after the single
    re-executed instruction retires, at which point the handler restores the
    restrictive permissions. See [EPT-switch single-step](ept-switch-single-step.md).

??? example "Observable exit-qualification decoding"
    ```
    [vmexit] reason=EPT_VIOLATION
      GUEST_PHYSICAL_ADDRESS = 0x1f3a000
      EXIT_QUALIFICATION     = 0x181
        bit0 read    = 1     <- data read attempted
        bit1 write   = 0
        bit2 exec    = 0
        bit7 gva-xlat= 1     <- GPA is translation of a guest-linear address
        bit8 gla-vld = 1
      => guest performed a data READ of a page whose EPT R bit is 0
    ```

## Detection

- A guest can *infer* that pages are being trapped: an EPT violation that is handled
  by relax-execute-then-MTF-restore inflates the latency of the affected access,
  giving a timing side channel. Tight loops timing reads/fetches of suspected
  pages can reveal monitored regions.
- From the host/defender side, EPT violations are the authoritative event stream:
  unexpected violations on code pages, or asymmetric R/W/X leaf permissions, indicate
  a SLAT-based hook or introspection layer is installed.
- EPT *misconfiguration* exits in logs point at malformed (possibly attacker-staged)
  EPT entries rather than ordinary access faults.

## Mitigation

- The EPT/SLAT configuration must be owned exclusively by the trusted hypervisor;
  guest state must never influence which permissions an EPT leaf carries.
- Rate-limit or audit handler-driven permission flips; a flood of EPT violations on
  one GPA is a strong signal of a hook installed against a hot page.
- Under nested virtualization, the L0 hypervisor must faithfully shadow L1's EPT
  permissions and EPT-violation semantics, or a nested guest can be misled about its
  own isolation.
- Pair permission relaxation with MTF-based single-step restoration (never leave a
  page permanently permissive) so the monitored property is preserved across the
  re-executed instruction.

## References

- [Hypervisor From Scratch – Part 7: Using EPT & Page-Level Monitoring Features (Rayanfam Blog)](https://rayanfam.com/topics/hypervisor-from-scratch-part-7/)
- [Design of !epthook — HyperDbg Documentation](https://docs.hyperdbg.org/design/features/vmm-module/design-of-epthook)
- Intel 64 and IA-32 Architectures SDM, Vol. 3C, "VM Exits / EPT Violations" (Exit Qualification for EPT violations). (referenced indirectly via the above write-ups; not fetched directly here)
