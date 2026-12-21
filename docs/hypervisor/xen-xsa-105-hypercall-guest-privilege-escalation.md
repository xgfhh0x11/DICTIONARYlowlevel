# Xen XSA-105 hypercall guest privilege escalation

> Xen XSA-105 / CVE-2014-7155: missing supervisor-mode permission checks in x86 emulation of HLT, LGDT, LIDT, and LMSW let unprivileged HVM guest user code execute privileged instructions — a guest user → guest kernel escalation.

## Mechanism

!!! warning
    The slug alias "nobody to root" suggests a host escape; the primary sources
    (XSA-105, CVE-2014-7155) show the escalation is **within the guest** (guest
    user → guest kernel), on **HVM x86 guests only**. The content reflects that.

!!! note
    Xen's x86 instruction emulator (`x86_emulate`) emulates certain instructions
    when the CPU cannot run them directly (e.g. operands in MMIO, 32-bit PAE
    contexts near pagetable updates, or a guest altering an instruction after an
    invalid-opcode trap). The isolation invariant inside a guest is that
    privileged instructions only run from supervisor mode (CPL 0). XSA-105 is a
    **missing privilege-level check**: the emulation of `HLT`, `LGDT`, `LIDT`,
    and `LMSW` did not verify the vCPU was in supervisor mode. So unprivileged
    (CPL > 0) HVM guest user code can have one of these instructions emulated and
    thereby execute a privileged operation — e.g. installing its own IDT via
    `LIDT` — escalating from guest user to guest kernel.

This is a "forgot the permission check in emulation" class; compare the broader
emulator surface in [VM-exit handler interception](vm-exit-handler-interception.md).

## Walkthrough

Public reference: Xen Security Advisory 105 and NVD CVE-2014-7155. Conceptual
path (illustrative; advisory states the class):

1. As HVM guest **user-mode** (CPL > 0) code, arrange for one of `HLT`/`LGDT`/
   `LIDT`/`LMSW` to be emulated — e.g. via an MMIO operand, the PAE-mode
   pagetable-adjacent path, or the documented invalid-opcode-then-rewrite trick.
2. Because the emulator omits the supervisor-mode check, the privileged operation
   executes despite the caller running at user privilege (e.g. `LIDT` loads an
   attacker-chosen IDT).
3. From there, controlling the descriptor tables yields guest-kernel privilege.

Expected observable: emulation of `HLT`/`LGDT`/`LIDT`/`LMSW` originating from a
user-mode CPL inside an HVM guest, or guest crashes tied to descriptor-table
loads.

!!! warning
    Patched issue documented for the bug class. Conceptual only.

## Detection

- In-guest integrity monitoring of IDT/GDT base changes from non-kernel context.
- Hypervisor-side: emulation of `HLT`/`LGDT`/`LIDT`/`LMSW` reached from CPL > 0 in
  HVM guests.

## Mitigation

- Apply `xsa105.patch`, which adds the supervisor-mode permission checks.
  Affected: Xen 3.2.x and later (NVD: 4.4.x and earlier); **HVM guests only, PV
  unaffected, x86 only**. Impact is confined to the guest (user→kernel escalation
  or guest crash), not a host escape.

## References

- Xen Security Advisory 105, "Missing privilege level checks in x86 HLT, LGDT,
  LIDT and LMSW emulation", <https://xenbits.xen.org/xsa/advisory-105.html>
- NVD, CVE-2014-7155, <https://nvd.nist.gov/vuln/detail/CVE-2014-7155>
