# Nested-virtualization fuzzing via harness VMs

> Fuzzing the L0 hypervisor's nested-virtualization interface from inside a purpose-built L1 "harness VM" — generating and mutating VMX/SVM operations, hypercalls, and VMCS state from where they are actually reachable, instead of from an unprivileged guest that can't touch them (the NecoFuzz approach).

## Mechanism

!!! note
    The nested-virt interface — `VMXON`/`VMPTRLD`, `VMREAD`/`VMWRITE`,
    `VMLAUNCH`/`VMRESUME`/`VMRUN`, INVEPT, and the associated VMCS/VMCB field space —
    is only exercised by code running *as a hypervisor*. A normal unprivileged guest
    process cannot issue those instructions, so traditional guest-side fuzzers never
    reach the L0 emulation handlers that process them. That code is exactly where the
    nested-virt bug class lives (validation gaps, double-fetches, OOB on VMCS field
    offsets — see [L2-to-L1 escape](l2-to-l1-escape.md)).

    The harness-VM idea: run an instrumented **L1 guest** whose whole job is to *be*
    the fuzzer. From inside L1 it has natural access to the nested-virt opcodes and
    can drive VMCS12/VMCB12 fields, control bitmaps, EPT pointers, and hypercalls
    with mutated inputs, then `VMLAUNCH` into a throwaway L2 to trigger L0's merge and
    exit-handling paths. The invariant under test is that **L0 must remain safe for
    any L1-supplied control state**; the harness systematically violates the
    well-formedness L0 assumes, surfacing memory-safety and logic bugs. Coverage and
    crash signals are collected to guide mutation.

## Walkthrough

Public reference: NecoFuzz (EuroSys '26). Conceptual setup:

1. Boot an L1 harness VM under the target L0 (e.g. KVM) with nested virtualization
   enabled.
2. Inside L1, the fuzzer constructs VMX/SVM state — VMCS12/VMCB12 fields, MSR/IO
   bitmaps, `ept_pointer`, control fields — seeding from valid templates.
3. It mutates fields and issues the operation (`VMWRITE` then `VMLAUNCH`, or a
   hypercall), driving L0's emulation/merge into a disposable L2.
4. Coverage feedback from L0 guides further mutation; crashes/hangs in L0 are
   triaged as candidate vulnerabilities.

Expected observable: the fuzzer reaches deep L0 nested-virt code paths unreachable
from a plain guest, and reports crashes corresponding to real bugs (NecoFuzz reports
finding bugs/CVEs in production nested-virt implementations).

!!! warning
    Only fuzz hypervisors you are authorized to test; nested-virt fuzzing can crash
    the host. This is a *defensive* discovery technique — it finds the same bugs an
    [L2-to-L1 escape](l2-to-l1-escape.md) would weaponize.

## Detection

- On a monitored host, harness-driven fuzzing manifests as a flood of malformed
  VMX/SVM operations and frequent L0 emulation faults from one L1 — a clear anomaly
  versus a benign nested hypervisor.

## Mitigation

- Use the technique offensively-for-defense: integrate nested-virt fuzzing into
  hypervisor CI to catch validation/double-fetch/OOB bugs before release.
- Harden L0 emulation: validate-once VMCS copies, strict field-offset bounds, fuzz
  the merge paths.

## References

- "NecoFuzz: Effective Fuzzing of Nested Virtualization via Fuzz-Harness Virtual
  Machines" (EuroSys '26). https://arxiv.org/pdf/2512.08858
