# Linux KVM nested SVM int_ctl AVIC bypass (CVE-2021-3653)

> KVM's nested-SVM code fails to sanitize the L1-supplied `int_ctl` VMCB field, letting a malicious L1 enable AVIC for L2 and obtain host-physical write access.

## Mechanism

!!! note
    On AMD SVM, a guest hypervisor (L1) launches L2 with `VMRUN` against an L2
    `VMCB`. KVM (L0) merges L1's control state into the real VMCB it runs.
    **AVIC** (Advanced Virtual Interrupt Controller) uses guest-supplied physical
    addresses (e.g. a backing/APIC page) that hardware writes to directly.

    The broken invariant: when copying the L2 control area, KVM must not blindly
    inherit AVIC-related bits from the L1-provided `int_ctl` field, because **AVIC
    is not supported together with nesting** and those address fields are not
    validated/translated for the nested context. The fix is summarized as
    "*avoid picking up unsupported bits from L2 in `int_ctl`*."

    By setting the AVIC-enable bit in `int_ctl`, a malicious L1 turns on AVIC for
    L2 while supplying its own (guest-controlled) backing addresses. Hardware then
    performs **writes to host physical memory** chosen by the guest — a large
    subset of host RAM — enabling host memory corruption, data leak, host crash,
    or a guest-to-host escape. The privilege boundary crossed is L2/L1 guest →
    L0 host.

## Walkthrough

Public, patched material: oss-security disclosure by Maxim Levitsky (Red Hat),
Red Hat Bugzilla 1983686, upstream fix commit
`0f923e07124df069ba68d8bb12324398f4b6b709` (fixed before 5.14-rc7; the relevant
behaviour dates back to AVIC's introduction). Conceptual reproduction path:

1. On an AMD host with nested SVM and AVIC support present, the guest acts as L1.
2. L1 prepares an L2 `VMCB` and sets the **AVIC-enable bit in `int_ctl`**, with
   AVIC backing/address fields pointing at attacker-chosen pages.
3. L1 issues `VMRUN`; pre-fix KVM copies the unsupported `int_ctl` bits into the
   VMCB it runs for L2.
4. With AVIC active under nesting, hardware performs writes to host-physical pages
   the guest controls.

!!! warning
    Conceptual only. No struct offsets, address layouts, or weaponized sequence
    are given.

## Detection

- Audit nested-SVM VMCB merge code for unfiltered propagation of `int_ctl` AVIC
  bits from the L1-provided control area.
- On AMD hosts, unexpected enablement of AVIC for nested guests, or AVIC backing
  pages resolving to host-physical regions, is anomalous.
- Confirm kernel version against the CVE-2021-3653 fix; watch for host memory
  corruption / crashes correlated with nested AMD guests.

## Mitigation

- Apply the upstream fix (mask unsupported `int_ctl` bits when building the nested
  VMCB), present in patched 5.x kernels and vendor backports.
- Disable nested virtualization where not required: `modprobe kvm_amd nested=0`.
- Treat all L1-supplied VMCB control fields as untrusted; validate/clear features
  unsupported under nesting before use.

## References

- oss-security — "[CVE-2021-3653, CVE-2021-3656] SVM nested virtualization issues in KVM" (Maxim Levitsky). https://www.openwall.com/lists/oss-security/2021/08/16/1
- Red Hat Bugzilla 1983686 — CVE-2021-3653 (AVIC support). https://bugzilla.redhat.com/show_bug.cgi?id=1983686
- Ubuntu Security — CVE-2021-3653. https://ubuntu.com/security/CVE-2021-3653
