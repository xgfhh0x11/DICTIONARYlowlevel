# Linux KVM nested x2APIC MSR access flaw (CVE-2019-3887)
> CVE-2019-3887: when building the L2 MSR bitmap, nested KVM fails to gate the x2APIC MSR intercepts on VMCS12's "virtualize x2APIC mode" control, letting an L2 guest read/write the L0 host's APIC MSRs.

## Mechanism

!!! note "Bug class: missing intercept gate at the nested MSR-bitmap merge"
    The boundary at risk is **L1/L2 guest -> L0 host**. On Intel VMX, KVM lets a
    guest touch certain APIC MSRs without a VM-exit by clearing their bits in
    the **MSR bitmap**. For nested guests, KVM merges VMCS01's bitmap with
    VMCS12's to produce VMCS02's effective bitmap in
    `nested_vmx_prepare_msr_bitmap()`.

    The invariant that is broken: x2APIC MSR pass-through must only be enabled
    when **"virtualize x2APIC mode"** is actually active for that level. The
    flawed merge disabled the x2APIC MSR intercepts without re-checking the
    VMCS12 "virtualize x2APIC mode" control. An L1 hypervisor could therefore
    construct a state — e.g. enable "APIC-register virtualization" while
    "virtualize x2APIC mode" is **off** — in which L2's x2APIC MSR accesses are
    serviced against **L0's** APIC page instead of being intercepted or
    redirected. See [nested-virtualization](nested-virtualization.md)
    and [l2-to-l1-escape](l2-to-l1-escape.md).

    The practical impact is an information leak of / interference with the host
    APIC register values, and potentially a host-kernel crash (DoS).

## Walkthrough

High-level reproduction shape drawn from the public LKML patch and Red Hat
advisory (nested virtualization must be enabled, `kvm_intel nested=1`):

1. An L1 guest hypervisor sets up VMCS12 so that **"APIC-register
   virtualization"** is enabled but **"virtualize x2APIC mode"** is **not**.
2. KVM merges the bitmaps; because the x2APIC MSR intercepts are not guarded by
   the x2APIC-mode control, VMCS02 ends up with those MSR accesses
   **un-intercepted**.
3. L2 issues `RDMSR`/`WRMSR` against the x2APIC MSR range; the accesses land on
   L0's virtual-APIC state rather than being trapped.
4. L1/L2 thereby observes or perturbs the host APIC registers, crossing the
   nested isolation boundary.

The fix explicitly guards VMCS02's x2APIC MSR intercepts with VMCS12's
"virtualize x2APIC mode" control during the bitmap merge.

??? example "Representative shape of the fix (arch/x86/kvm/vmx/nested.c)"
    ```c
    /* Only relax x2APIC MSR intercepts in VMCS02 when VMCS12 actually
     * requests "virtualize x2APIC mode"; otherwise keep them intercepted. */
    if (nested_cpu_has_virt_x2apic_mode(vmcs12)) {
            /* ... selectively disable intercepts for the x2APIC MSR range ... */
    }
    ```

!!! warning "Illustrative fragment"
    Conceptual representation of the patch intent, not a verbatim copy. See the
    cited LKML thread / kernel changelog for exact code.

## Detection

- On Intel hosts with **nested virtualization enabled**, watch for guests that
  enable APIC-register virtualization while toggling "virtualize x2APIC mode"
  off — anomalous VMCS12 control combinations.
- Host kernel **crashes/oops correlated with nested guests** touching the
  x2APIC MSR range; DoS is the documented worst case.
- Audit which tenants are granted nested virtualization at all — the flaw is
  unreachable without it.
- Vendor distro changelogs (4.19.35, 5.0.8) reference the fix; a host older
  than those on a 4.16+ kernel is presumptively exposed.

## Mitigation

- **Fixed upstream** by the nVMX x2APIC MSR-leak patch (merged for 5.1, and
  backported — see Linux 4.19.35 / 5.0.8 changelogs). Apply your distribution's
  patched kernel (Red Hat RHSA-2019:2703/2741; Ubuntu USN-3979/3980).
- **Workaround:** disable nested virtualization for untrusted guests
  (`modprobe kvm_intel nested=0`). Nested VMX is the only attack surface.
- Limit `/dev/kvm` and nested-guest privileges to trusted workloads.

## References

- [NVD: CVE-2019-3887](https://nvd.nist.gov/vuln/detail/CVE-2019-3887)
- [LKML: KVM: x86: nVMX: close leak of L0's x2APIC MSRs (CVE-2019-3887)](https://lkml.iu.edu/hypermail/linux/kernel/1904.0/06997.html)
- [kernel.org ChangeLog-4.19.35](https://cdn.kernel.org/pub/linux/kernel/v4.x/ChangeLog-4.19.35)
- [kernel.org ChangeLog-5.0.8](https://cdn.kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.0.8)
