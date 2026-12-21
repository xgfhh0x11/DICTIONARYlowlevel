# Linux KVM lapic incomplete-cleanup on VCPU init (CVE-2021-4032)

> A memory-allocation failure while constructing a vCPU's emulated Local APIC leaves KVM's `kvm_free_lapic` cleanup path in an inconsistent state, mishandling the error and crashing the host kernel (denial of service).

## Mechanism

!!! note
    When KVM creates a vCPU it sets up an emulated Local APIC (`arch/x86/kvm/lapic.c`,
    `kvm_create_lapic`), allocating the apic object and its register page. The invariant
    that broke is that the **error/teardown path must mirror exactly what construction
    succeeded in allocating**. On an allocation failure during vCPU construction, the
    cleanup in `kvm_free_lapic` mishandled the partially-initialized state — freeing or
    dereferencing resources that were never fully set up — so memory errors during vCPU
    INIT/construction are mishandled and can crash the kernel.

This is an incomplete-cleanup / inconsistent-error-path defect: the bug is in the
*failure* handling, not the success path. Triggering it requires being able to provoke
the allocation failure during vCPU setup, so impact is a [DoS](../primitive/use-after-free.md)-class
host crash by a privileged local actor rather than a remote guest escape.

## Walkthrough

Conceptual reproduction from the Red Hat / distro advisories (fix landed for 5.15):

1. A local actor with the privilege to create vCPUs initiates vCPU construction, which
   allocates the per-vCPU LAPIC and its register page.
2. Under memory pressure (or an injected allocation failure), one of those allocations
   **fails** partway through setup.
3. The error path invokes `kvm_free_lapic` against a vCPU whose LAPIC state is only
   partially initialized.
4. Because cleanup does not correctly account for the partial state, the kernel
   mishandles the memory error and can **crash**, denying service to the host.

!!! warning
    Reachability depends on inducing an allocation failure at the wrong moment, so this is
    primarily a robustness/DoS bug for environments that let lower-trust tenants spin up
    vCPUs, not a straightforward guest-to-host primitive.

??? example "Defect class"
    Asymmetric init vs. teardown: the success path conditionally allocates several
    resources, but the failure path assumes a fully-built object. Correct error handling
    must free exactly (and only) what was allocated, checking each pointer before use.

## Detection

- **Host kernel oops / panic** during vCPU creation, with a backtrace through
  `kvm_free_lapic` / LAPIC setup, especially under memory pressure.
- Correlate host crashes with bursts of VM/vCPU creation and with low-memory conditions
  (OOM-adjacent allocation failures).
- Track host kernel version against the CVE-2021-4032 fix on hosts that permit
  lower-trust VM lifecycle operations.

## Mitigation

- **Apply the upstream fix and vendor backports** (fix targeted ~5.15-rc7 and was
  backported by distributions); see the Red Hat / Ubuntu / SUSE trackers.
- Keep host kernels current and constrain who may create vCPUs / VMs on shared hosts.
- General hardening: avoid running the host under sustained memory pressure where
  allocation-failure error paths are more likely to be exercised.

See also [linux-kvm-memslot-deletion-use-after-free](linux-kvm-memslot-deletion-use-after-free.md)
for a related KVM lifecycle/cleanup bug class.

## References

- [Red Hat Bugzilla 2027403 (CVE-2021-4032)](https://bugzilla.redhat.com/show_bug.cgi?id=2027403)
- [Ubuntu CVE-2021-4032](https://ubuntu.com/security/CVE-2021-4032)
- [SUSE CVE-2021-4032](https://www.suse.com/security/cve/CVE-2021-4032.html)
- [NVD CVE-2021-4032](https://nvd.nist.gov/vuln/detail/CVE-2021-4032)
