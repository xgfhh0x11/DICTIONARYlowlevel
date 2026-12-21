# Linux KVM nested VMX L2-to-L1 emulation leak (CVE-2020-2732)

> KVM's nested-VMX instruction emulation does not fully honour L1's interception bitmaps, so an L2 guest can trick L0 into accessing L1 resources that L1's policy meant to keep hidden.

## Mechanism

!!! note
    In nested VMX (Intel), L0 (KVM) sometimes **emulates** an instruction on
    behalf of L1 while L2 is running. Before doing so it should consult L1's
    configured **interception policy** — the I/O-port and MSR **bitmaps** in L1's
    VMCS — to decide whether the access is even permitted, and whether it should
    instead exit to L1.

    The broken invariant: emulation on behalf of L1 must respect every relevant
    L1 intercept. KVM's `vmx_check_intercept` was **incompletely implemented**
    (it carried a "TODO: check more intercepts" note), so for certain emulated
    instructions the **I/O / MSR interception bitmaps were not checked**. As a
    result a malicious or buggy **L2 can steer L0 into emulating an instruction
    that L1 never intended to allow**, causing L0 to access **sensitive L1
    resources** (I/O ports, MSRs) that L1 policy meant to keep inaccessible to L2.

    The boundary crossed is L2 reaching across L1's configured isolation — an
    information-leak / policy-bypass within nested virtualization (Intel only).

## Walkthrough

Public, patched material: oss-security "CVE-2020-2732: Nested VMX vulnerability"
(reported via Oracle; fix series mailed by Paolo Bonzini, Red Hat), fixed in the
Linux 5.6 cycle. Conceptual reproduction path:

1. On an Intel host with nested VMX, the guest acts as L1 and configures L2 with
   I/O-port / MSR intercept bitmaps intended to restrict L2.
2. L2 issues an instruction along a path where L0 chooses to emulate on L1's
   behalf (e.g. an I/O or MSR access).
3. Pre-fix `vmx_check_intercept` skips the relevant bitmap check, so L0 completes
   the emulation instead of enforcing L1's intercept.
4. The emulated access touches an L1 resource that L1's policy meant to keep out
   of reach.

```c
// Conceptual: emulation proceeding without consulting L1's I/O / MSR bitmaps.
// (pre-fix vmx_check_intercept carried a "TODO: check more intercepts")
```

!!! warning
    Conceptual only. No instruction sequence or resource map is provided.

## Detection

- Audit nested-VMX emulation entry points for instructions emulated on L1's behalf
  without consulting L1's I/O / MSR interception bitmaps.
- Anomalous L2 access to I/O ports or MSRs that L1's bitmaps were configured to
  trap is the behavioural signature.
- Confirm kernel version against the CVE-2020-2732 fix (Linux 5.6+ / backports).

## Mitigation

- Apply the upstream fix: disallow emulating instructions on L1's behalf in guest
  mode where intercepts cannot be fully validated, and add the missing I/O-port /
  MSR intercept checks. Present in Linux 5.6+ and vendor backports.
- Disable nested virtualization where not required: `modprobe kvm_intel nested=0`.
- Treat L1-configured interception bitmaps as authoritative; never complete an
  emulation that bypasses them.

## References

- oss-security — "CVE-2020-2732: Nested VMX vulnerability". https://www.openwall.com/lists/oss-security/2020/02/25/3
- Phoronix — "Intel KVM CVE-2020-2732" (vmx_check_intercept / 5.6 fix). https://www.phoronix.com/news/Intel-KVM-CVE-2020-2732
- Ubuntu kernel patch — "KVM: nVMX: Don't emulate instructions in guest mode". https://patchwork.ozlabs.org/project/ubuntu-kernel/patch/20200227185125.650784-7-cascardo@canonical.com/
