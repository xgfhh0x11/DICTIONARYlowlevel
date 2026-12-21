# Synthetic cluster IPI hypercall (HvCallSendSyntheticClusterIpi)

> A Hyper-V paravirtualized inter-processor-interrupt facility: one hypercall delivers an IPI vector to a set of virtual processors (including >64 in a single call), replacing multiple APIC writes that would each cause a VM-exit.

## Mechanism

!!! note
    Delivering an IPI through the local APIC requires MMIO/MSR writes that each trap
    to the hypervisor (a VM-exit) and, for >64 targets, multiple ICR programmings.
    The **paravirtual IPI** enlightenment lets an enlightened guest instead issue a
    single hypercall, `HvCallSendSyntheticClusterIpi`, passing the **interrupt vector**
    and a **target virtual-processor set**; the hypervisor injects the interrupt into
    all targets at once. The performance invariant is that one guest→hypervisor
    transition replaces many APIC-induced exits — `HvCallSendSyntheticClusterIpi` can
    target more than 64 vCPUs simultaneously, whereas APIC access "requires more than
    one access (and thus exit to the hypervisor)". The attack-surface relevance: a PV
    IPI hypercall is a guest-controlled input to the host's hypercall handler (vector
    and processor-set parsing), so it is part of the hypercall fuzzing surface and must
    validate the target set.

## Walkthrough

Public reference: QEMU's Hyper-V enlightenments documentation (`hv-ipi`). An
enlightened guest enables and uses it as follows:

1. Expose the enlightenment to the guest. In QEMU/KVM this is the `hv-ipi` CPU flag
   (which depends on `hv-vpindex`):
   ```
   -cpu host,hv-vpindex,hv-ipi
   ```
   With it, "HvCallSendSyntheticClusterIpi hypercall may target more than 64 virtual
   CPUs simultaneously".
2. The guest kernel, instead of writing the APIC ICR per target, issues the hypercall
   with `{vector, target vp_set}`. Windows uses it as a *fast* hypercall (parameters
   in registers); a sparse "Ex" form (`...IpiEx`) encodes large/sparse VP banks.
3. The hypervisor validates the processor set and injects `vector` into each target
   vCPU, then returns — one VM-exit instead of many.

Expected observable: under the PV path, IPI-heavy workloads show far fewer
APIC-related VM-exits; `kvm_stat` / exit counters drop for the IPI pattern.

!!! warning
    This is a legitimate performance enlightenment; it is documented here as host
    attack surface (guest-controlled hypercall input), not an exploit.

## Detection

- Host/VMM side: monitor hypercall frequency and the vector/target-set arguments;
  malformed or out-of-range target sets are a red flag and should be counted.
- Differential: comparing APIC-exit counts to PV-IPI hypercall counts confirms the
  path in use.

## Mitigation

- Keep KVM/Hyper-V current so the hypercall handler validates the vector and the
  (possibly sparse) target VP set before injection.
- Only advertise PV-IPI to guests that need it; the enlightenment is opt-in
  (`hv-ipi`), so untrusted guests can be denied the extra hypercall surface.
- Treat the hypercall path as fuzzable host code — see
  [VM-exit injection fuzzing](vm-exit-injection-fuzzing.md) and
  [hypercall fuzzing](hypercall-fuzzing.md).

## References

- QEMU — Hyper-V Enlightenments (`hv-ipi` / HvCallSendSyntheticClusterIpi): https://qemu.readthedocs.io/en/v9.1.3/system/i386/hyperv.html
