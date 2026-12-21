# Linux KVM SynIC/STIMER MSR NULL deref (CVE-2022-2153)

> A VMM writing Hyper-V SynIC/synthetic-timer MSRs on a vCPU that has no in-kernel APIC drives KVM into a NULL pointer dereference and host kernel oops.

## Mechanism

!!! note
    KVM emulates Microsoft's Hyper-V enlightenments, including the Synthetic Interrupt Controller (SynIC) and synthetic timers (STIMER). Synthetic timer expiry ultimately delivers interrupts through the vCPU's local APIC. KVM's design assumes that when SynIC/STIMER processing runs, the vCPU has a fully initialized in-kernel local APIC (`vcpu->arch.apic`).

    The broken invariant: that assumption was not enforced on the MSR-write path. A user-space VMM can configure a vCPU so the APIC object is absent (NULL) yet still program the SynIC/STIMER MSRs and enter guest mode. When timer processing later runs (`kvm_hv_process_stimers()`), it reaches code that dereferences the APIC without checking that it exists. Because the input (which MSRs are written, and the vCPU init order) is fully controlled by the local VMM process via ioctls, an unprivileged local user who can open `/dev/kvm` can deterministically reach a NULL dereference in host kernel context — crossing the user/host-kernel boundary as a denial of service.

## Walkthrough

Per the public Red Hat analysis (Bugzilla 2069736) and the upstream fix series, the logical reproduction is:

1. Open `/dev/kvm`, create a VM and a vCPU, but do **not** create the in-kernel local APIC for that vCPU (skip the irqchip/LAPIC setup), so `vcpu->arch.apic` stays NULL.
2. Enable Hyper-V emulation and write the SynIC/STIMER MSRs (`kvm_hv_set_msr`) to arm a synthetic timer.
3. Run the vCPU. On the timer path, `kvm_hv_process_stimers()` proceeds to deliver through the APIC and dereferences the NULL pointer, producing a kernel oops.

??? example "The corrective change (conceptual)"
    The fix series (commits `00b5f37189d2`, `7ec37d1cbe17`, `b1e34d325397`) hardens the SynIC/STIMER paths so that SynIC functionality is gated on the presence of an in-kernel APIC: MSR writes that require SynIC are rejected / treated as invalid when the vCPU lacks a LAPIC, eliminating the unchecked dereference. The general pattern is "validate the prerequisite object (APIC) before any path that consumes it."

!!! warning
    Impact is a host **denial of service** (kernel NULL deref / oops), not host code execution. The trigger requires local access to `/dev/kvm`; on a multi-tenant host this is reachable from any process permitted to launch VMs.

## Detection

- Inspect `dmesg`/kernel logs for a NULL-pointer-dereference oops whose backtrace includes Hyper-V/SynIC/stimer symbols (e.g. `kvm_hv_process_stimers`, `stimer_*`, `synic_*`) — a strong post-hoc signal.
- Audit which local users/services can open `/dev/kvm` (permissions, `kvm` group membership, container device access). Unexpected VMM creation by low-trust principals is the prerequisite to watch.
- For fuzzing/validation hosts, run with `KASAN`/`KCSAN` and KVM tracepoints enabled to catch SynIC MSR writes on APIC-less vCPUs before they oops.
- Crash-loop monitoring: repeated host kernel panics correlated with a single tenant's VM-create activity suggests deliberate triggering.

## Mitigation

- **Patch.** Update to a kernel containing the fix series (`00b5f37189d2`, `7ec37d1cbe17`, `b1e34d325397`); fixed upstream in 5.18 and backported by major distributions (RHEL 8/9 errata, others).
- **Restrict `/dev/kvm`.** Limit which principals may create VMs — only trusted virtualization daemons should hold access; remove broad `kvm` group membership.
- **Sandbox the VMM.** Run QEMU/VMM under least privilege (seccomp, dedicated unprivileged uid) so a crash path is harder to reach and contained.
- Apply vendor errata on long-lived hosts and reboot to load the patched module.

## References

- [NVD — CVE-2022-2153](https://nvd.nist.gov/vuln/detail/CVE-2022-2153)
- [Red Hat Bugzilla 2069736 — CVE-2022-2153 kernel: kvm SynIC/STIMER NULL deref](https://bugzilla.redhat.com/show_bug.cgi?id=2069736)
- [oss-security — CVE-2022-2153 KVM SynIC/STIMER NULL dereference](https://www.openwall.com/lists/oss-security/2022/06/22/1)
- [torvalds/linux commit 00b5f37189d2](https://github.com/torvalds/linux/commit/00b5f37189d24ac3ed46cb7f11742094778c46ce)
- [torvalds/linux commit b1e34d325397](https://github.com/torvalds/linux/commit/b1e34d325397a33d97d845e312d7cf2a8b646b44)
