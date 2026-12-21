# Linux KVM nested SVM virt_ext intercept bypass (CVE-2021-3656)

> KVM's nested-SVM code fails to sanitize the L1-supplied `virt_ext` VMCB field, letting a malicious L1 disable VMLOAD/VMSAVE intercepts (and VLS) for L2 and reach host-physical memory.

## Mechanism

!!! note
    On AMD SVM, L0 (KVM) builds the effective control area for an L2 run from the
    L1-supplied `VMCB`. The `VMLOAD`/`VMSAVE` instructions move a block of CPU
    state (segment bases, MSR-like fields) to/from a VMCB-pointed physical
    address. KVM normally **intercepts** these for nested guests so it can vet and
    translate the address; **VLS** (Virtual VMLOAD/VMSAVE) can let hardware run
    them without an exit.

    The broken invariant: KVM must always keep VMLOAD/VMSAVE under control for L2
    and must not inherit the L1-provided `virt_ext` field unfiltered. Pre-fix,
    a malicious L1 could set bits in `virt_ext` to **disable both the
    VMLOAD/VMSAVE intercepts and enable VLS** for L2. The fix is summarized as
    "*always intercept VMLOAD/VMSAVE when nested*."

    With interception off and VLS on, L2 executes `VMLOAD`/`VMSAVE` against a
    guest-chosen physical address that KVM never validated, allowing **reads and
    writes of host physical memory** — host corruption, data leak, crash, or a
    guest-to-host escape. The boundary crossed is L2/L1 guest → L0 host.

## Walkthrough

Public, patched material: oss-security disclosure by Maxim Levitsky and Paolo
Bonzini (Red Hat), Red Hat Bugzilla 1983988, upstream fix commit
`c7dfa4009965a9b2d7b329ee970eb8da0d32f0bc` (relevant behaviour dates to the VLS
support added in ~4.13). Conceptual reproduction path:

1. On an AMD host with nested SVM, the guest acts as L1 and prepares an L2 `VMCB`.
2. L1 sets the `virt_ext` bits that **turn off VMLOAD/VMSAVE interception** and
   enable VLS for L2.
3. L1 issues `VMRUN`; pre-fix KVM honours `virt_ext`, so L2 runs without those
   intercepts.
4. L2 executes `VMLOAD`/`VMSAVE` against an attacker-controlled physical address,
   touching host-physical memory.

!!! warning
    Conceptual only — no offsets, no validated address layouts, no turnkey chain.

## Detection

- Audit nested-SVM control-area construction for unfiltered use of L1's `virt_ext`
  and for paths that drop VMLOAD/VMSAVE interception under nesting.
- On AMD hosts, nested guests with VMLOAD/VMSAVE intercepts unexpectedly cleared,
  or VLS enabled for L2, is anomalous.
- Confirm kernel version against the CVE-2021-3656 fix; correlate host memory
  corruption / crashes with nested AMD guests.

## Mitigation

- Apply the upstream fix (always intercept VMLOAD/VMSAVE for nested guests; do not
  inherit unsupported `virt_ext` bits), present in patched 5.x kernels and vendor
  backports.
- Disable nested virtualization where not required: `modprobe kvm_amd nested=0`.
- Treat L1-supplied VMCB control fields as untrusted; never relax host intercepts
  based on guest-provided feature bits.

## References

- oss-security — "[CVE-2021-3653, CVE-2021-3656] SVM nested virtualization issues in KVM" (Maxim Levitsky / Paolo Bonzini). https://www.openwall.com/lists/oss-security/2021/08/16/1
- Red Hat Bugzilla 1983988 — CVE-2021-3656 (VMLOAD/VMSAVE). https://bugzilla.redhat.com/show_bug.cgi?id=1983988
- Ubuntu Security — CVE-2021-3656. https://ubuntu.com/security/CVE-2021-3656
