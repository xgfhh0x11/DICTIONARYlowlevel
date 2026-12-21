# MSR bitmap interception

> Selectively trapping guest `RDMSR`/`WRMSR` by pointing the VMCS MSR-bitmap address at a 4 KB bitmap, so only flagged MSRs cause VM-exits while the rest run at native speed — the per-MSR access-control primitive a hypervisor uses to mediate model-specific registers.

## Mechanism

!!! note
    Every `RDMSR`/`WRMSR` could in principle VM-exit, but trapping *all* of them is
    too slow. VMX provides the **"use MSR bitmaps" VM-execution control**: when set,
    the VMCS field `MSR_BITMAP` points at a 4 KB, 4 KB-aligned region split into four
    1 KB quadrants:

    - read bitmap, low MSRs `0x00000000–0x00001FFF`
    - read bitmap, high MSRs `0xC0000000–0xC0001FFF`
    - write bitmap, low MSRs
    - write bitmap, high MSRs

    For an in-range MSR, the corresponding bit decides the exit: bit = 1 -> VM-exit,
    bit = 0 -> execute natively. An access to any MSR **outside** both ranges always
    VM-exits (regardless of the bitmap). The invariant: the hypervisor decides,
    per-MSR and per-direction, which register accesses it must mediate; on an exit it
    emulates/virtualizes the access (e.g. faking a value, hiding a feature, or
    enforcing a policy). Getting this bitmap wrong is a security bug — e.g. leaving a
    sensitive host MSR un-trapped (compare
    [nested_svm_vmrun host MSR control](kvm-nested-svm-nested-svm-vmrun-host-msr-control.md),
    where a freed nested MSR bitmap exposes host MSRs).

## Walkthrough

Public reference: Intel SDM Vol. 3C (MSR bitmaps; RDMSR/WRMSR exit conditions).
Conceptual setup in a minimal hypervisor:

1. Allocate a 4 KB-aligned page, zero it (default: no exits for in-range MSRs).
2. Enable "use MSR bitmaps" in the processor-based VM-exec controls and write the
   page's physical address into the `MSR_BITMAP` VMCS field.
3. To trap, e.g., writes to `IA32_LSTAR` (`0xC0000082`), set its bit in the
   *write/high* quadrant:
   ```
   index = LSTAR - 0xC0000000 = 0x82
   set bit 0x82 in write-high bitmap quadrant
   ```
4. On a guest `WRMSR LSTAR`, the CPU VM-exits with reason "WRMSR"; the handler reads
   `ECX`/`EDX:EAX`, applies policy (see
   [IA32 LSTAR MSR write interception](ia32-lstar-msr-write-interception.md)), then
   resumes.

??? example "Exit-reason check sketch"
    ```
    if exit_reason == EXIT_RDMSR or exit_reason == EXIT_WRMSR:
        msr = guest_ecx
        emulate(msr, direction)   # return faked value / enforce policy
        advance_guest_rip()
    ```

!!! warning
    A bitmap clear bit means *native* access — the guest touches the real MSR. Only
    leave host-sensitive MSRs un-trapped if that is truly safe; nested setups must
    *merge* L1's and L0's bitmaps so L0 never drops its own required traps.

## Detection

- A guest can time `RDMSR`/`WRMSR`: trapped MSRs are markedly slower (VM-exit
  latency) than native ones, fingerprinting which MSRs the hypervisor intercepts
  (see [VM-exit latency fingerprinting](vm-exit-latency-fingerprinting.md)).

## Mitigation

- Construct bitmaps conservatively: trap by default for sensitive MSRs; audit which
  MSRs are left native.
- In nested virtualization, correctly merge guest and host MSR bitmaps and never
  free/desynchronise the bitmap while a run consumes it.

## References

- Intel 64 and IA-32 Architectures Software Developer's Manual, Vol. 3C (MSR
  bitmaps; RDMSR/WRMSR VM-exit conditions). https://cdrdv2-public.intel.com/671506/326019-sdm-vol-3c.pdf
