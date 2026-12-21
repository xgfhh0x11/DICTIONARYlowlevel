# Linux KVM kvm_inject_page_fault info leak (CVE-2019-7222)

> When KVM emulates certain VMX instructions whose memory operand resolves to an MMIO address, it injects a page fault carrying an uninitialized exception structure, leaking host kernel stack contents into the guest via CR2 and the page-fault error code.

## Mechanism

!!! note
    On a page fault KVM populates a `struct x86_exception` (faulting address → CR2,
    plus an error code) and injects it into the guest through `kvm_inject_page_fault()`.
    The invariant that broke: some emulation paths called the injection helper while the
    exception structure had **not been fully initialized**. The guest-virtual-to-physical
    read helpers could return an error for an MMIO operand without zeroing the exception
    fields, so leftover **uninitialized kernel stack** bytes flowed into the injected
    CR2 and error code — values the guest can read.

This is an [uninitialized-stack-variable-infoleak](../kernel/uninitialized-stack-variable-infoleak.md):
a guest-readable side channel into host stack memory, weakening KASLR and aiding further
exploitation, rather than a direct memory-corruption primitive.

## Walkthrough

Conceptual reproduction from the upstream patch
("KVM: x86: work around leak of uninitialized stack contents (CVE-2019-7222)",
Paolo Bonzini; reported by Felix Wilhelm):

1. Guest executes an emulated VMX instruction with a **memory operand** —
   VMXON, VMCLEAR, VMPTRLD, VMWRITE (memory form), INVEPT, or INVVPID.
2. The operand pointer resolves to an **MMIO** address rather than ordinary RAM.
3. KVM's guest-memory read helper fails on the MMIO operand and the caller "blindly"
   calls `kvm_inject_page_fault()` with an exception struct that was never cleared.
4. The injected fault's CR2 and error code therefore contain **uninitialized host
   kernel stack** bytes, which the guest reads after the fault.

!!! warning
    The leak is repeatable and guest-driven; an attacker scripts the faulting sequence to
    harvest many stack words, defeating host kernel address randomization over time.

??? example "Fix shape (conceptual)"
    Zero the exception before use so only deterministic values reach the guest:
    ```c
    memset(exception, 0, sizeof(*exception));
    ```
    The patch notes the *ideal* fix is to abort to userspace via
    `handle_emulation_failure` → `KVM_EXIT_INTERNAL_ERROR`, but callers were not ready for
    that, so zeroing is the pragmatic interim workaround.

## Detection

- Hard to observe from the host directly (no crash); the signal is **kernel version**
  against the CVE-2019-7222 fix on hosts running untrusted guests.
- Guest-side/research telemetry: repeated emulated-VMX faults whose CR2 values look like
  kernel-range pointers rather than the guest's own operand address.
- Audit for KVM nested-VMX emulation paths that inject faults without initializing the
  exception structure.

## Mitigation

- **Apply the upstream fix / vendor backports** that zero the exception fields before
  injection (shipped Feb 2019; affected kernels through 4.20.5).
- Keep host kernels patched; the fix is small and low-risk.
- Defense in depth: disabling nested virtualization where unused removes much of the
  emulated-VMX attack surface.

See also [linux-kvm-nested-vmx-l2-to-l1-emulation-leak](linux-kvm-nested-vmx-l2-to-l1-emulation-leak.md)
and [uninitialized-stack-variable-infoleak](../kernel/uninitialized-stack-variable-infoleak.md).

## References

- [oss-security: three KVM bugs incl. CVE-2019-7222](https://www.openwall.com/lists/oss-security/2019/02/18/2)
- [Upstream patch (patchwork.kernel.org)](https://patchwork.kernel.org/project/kvm/patch/1549562945-5503-2-git-send-email-pbonzini@redhat.com/)
- [Tenable CVE-2019-7222](https://www.tenable.com/cve/CVE-2019-7222)
