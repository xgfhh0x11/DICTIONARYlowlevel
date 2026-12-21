# KVM nested SVM nested_svm_vmrun host MSR control (guest-to-host breakout)

> A double-fetch / TOCTOU bug in KVM's nested-SVM `nested_svm_vmrun` (CVE-2021-29657) that lets an AMD guest free the in-use nested MSR-permission bitmap and gain unrestricted access to host MSRs — a guest-to-host privilege boundary break.

## Mechanism

!!! note
    On AMD SVM, a guest hypervisor (L1) launches L2 by executing `VMRUN` against an
    L2 `VMCB`. KVM (L0) intercepts/emulates this in `nested_svm_vmrun`
    (`arch/x86/kvm/svm/nested.c`). To control which MSRs L2 may touch, KVM builds a
    **nested MSR-permission bitmap** (`svm->nested.msrpm`) — the SVM analogue of the
    [MSR bitmap](msr-bitmap-interception.md) — and points the real VMCB at it.

    The bug: `nested_svm_vmrun` **fetches the guest-supplied VMCB twice** without a
    consistency guarantee (a double-fetch TOCTOU). Combined with on-demand
    allocation of nested state, a malicious guest can race so that KVM launches an
    L2 *without* the intercept that protects host MSRs, or **frees the `msrpm`
    bitmap while it is still in use**. The broken invariant is that the MSR
    permission bitmap consumed by hardware must remain valid and restrictive for the
    lifetime of the run. Once the bitmap is freed/desynchronised, the guest gains
    **unrestricted RDMSR/WRMSR on host MSRs** — sufficient to corrupt host CPU state
    and pivot to full host compromise. This is a guest-to-host (escape-class) bug.

## Walkthrough

Public, patched material (Red Hat Bugzilla, upstream fix
`a58d9166a756a0f4a6618e4f593232593d6df134`, fixed in 5.12; affected ~5.10–5.12).
Conceptual reproduction path:

1. On an AMD host with nested SVM, the guest acts as an L1 hypervisor and prepares
   an L2 `VMCB` in its own memory.
2. The guest issues `VMRUN`; KVM enters `nested_svm_vmrun`, which reads the VMCB
   fields more than once.
3. The guest concurrently mutates the VMCB / triggers the on-demand nested-state
   allocation path so the validated view and the used view diverge — e.g. so that
   `Intercept VMRUN` is not set or `svm->nested.msrpm` is released.
4. With the MSR permission bitmap no longer enforcing restrictions, the guest reads
   and writes host MSRs directly.

!!! warning
    This is a race; reliability depends on winning the double-fetch window. Material
    here is illustrative of the bug class — do not treat it as a turnkey escape.

## Detection

- Audit the nested-SVM VMRUN path for repeated reads of guest-controlled VMCB
  fields and for lifetime/refcount handling of `svm->nested.msrpm`.
- Unexpected guest access to host MSRs (RDMSR/WRMSR on MSRs that should trap) is the
  behavioural signature.
- Verify kernel version against the CVE-2021-29657 fix.

## Mitigation

- Apply the upstream fix (single, consistent fetch of VMCB state; correct
  allocation/lifetime of the nested MSR bitmap), present in kernel 5.12+.
- Keep guest-supplied virtualization control structures copied once and validated;
  never re-read from guest memory after validation.
- Disable nested SVM (`kvm_amd.nested=0`) on hosts that do not need it.

## References

- Red Hat Bugzilla — CVE-2021-29657: "KVM: double fetch in nested_svm_vmrun can
  lead to unrestricted MSR access." https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2021-29657
