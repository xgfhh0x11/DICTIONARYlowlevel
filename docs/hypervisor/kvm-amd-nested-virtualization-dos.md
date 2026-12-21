# KVM AMD nested virtualization DoS
> CVE-2022-3344: a malicious L1 hypervisor declines to intercept an L2 shutdown/triple-fault, causing KVM to reset the vCPU while still in nested mode and crash the L0 host.

## Mechanism

!!! note "Bug class: state-machine confusion at the nested boundary"
    This is a **nested-state cleanup ordering** flaw in KVM's AMD SVM nested
    virtualization. The isolation boundary at risk is **L1 guest -> L0 host**:
    code running inside a guest hypervisor (L1) drives the host kernel (L0)
    into an inconsistent internal state, ending in a host crash.

    On AMD SVM (unlike Intel VMX) two facts combine dangerously:

    - INIT/shutdown events are **not latched** in non-root (guest) mode.
    - L1 is **not required to intercept** a triple fault (`SHUTDOWN`) that
      occurs in L2.

    When L2 triple-faults and L1 has chosen not to intercept it, KVM's
    `shutdown_interception()` handler reaches `kvm_vcpu_reset()` for a vCPU that
    is **still in guest mode** running off the nested control block (`vmcb02`).
    `kvm_vcpu_reset()` clears `vcpu->arch.hflags` directly without first calling
    the nested "leave" path, so the vCPU is left half-in / half-out of nested
    mode. A later transition (e.g. clearing `EFER.SVME`) triggers nested
    teardown that frees `vmcb02`, while other code paths still reference it —
    a use-after-free / NULL-deref in kernel context that panics L0.

    On Intel VMX the same trigger cannot occur because VMX **always** intercepts
    triple faults, redirecting them to L1, and VMX's triple-fault handler does
    not reset the vCPU.

## Walkthrough

Conceptual reproduction path (requires nested SVM enabled on an AMD host):

1. L0 host runs KVM with `kvm_amd nested=1`.
2. A malicious/buggy L1 guest hypervisor launches an L2 guest but configures
   `vmcb12` so that the `SHUTDOWN` (triple fault) intercept is **not** set.
3. L2 triggers a triple fault (any unrecoverable fault while no IDT entry is
   usable).
4. Because L1 did not intercept it, KVM handles the shutdown for the
   still-nested vCPU and resets it without leaving nested mode.
5. Subsequent guest activity drives KVM through nested teardown that frees
   `vmcb02`; the dangling reference causes a kernel panic on L0.

The upstream fix (commit `ed129ec9057f89d615ba0c81a4984a90345a1684`,
"KVM: x86: forcibly leave nested mode on vCPU reset") adds an explicit
nested-leave plus a guard in `kvm_vcpu_reset()`:

??? example "Representative shape of the fix (arch/x86/kvm/x86.c)"
    ```c
    void kvm_vcpu_reset(struct kvm_vcpu *vcpu, bool init_event)
    {
            /* ... */
            /* Forcibly drop out of nested mode BEFORE clearing hflags so the
             * vCPU can never be reset while still running off vmcb02. */
            kvm_leave_nested(vcpu);

            /* ... existing reset of registers / hflags ... */

            WARN_ON_ONCE(is_guest_mode(vcpu) || is_smm(vcpu));
    }
    ```

    Expected effect: after the fix, a vCPU reset always exits nested mode first,
    so `vmcb02` is never referenced after teardown and the host no longer
    panics; the `WARN_ON_ONCE` catches any future regression that leaves the
    vCPU in guest/SMM mode.

!!! warning "Illustrative fragment"
    The code block above is a representative shape of the public patch, not a
    verbatim copy. Consult the cited commit for the exact lines.

## Detection

- Host kernel **panic / oops originating in KVM SVM nested code** on AMD hosts
  that allow nested virtualization (`kvm_amd nested=1`) — look for backtraces
  through `kvm_vcpu_reset`, `shutdown_interception`, or nested-SVM teardown.
- Crash correlated with a guest that itself runs VMs (L1 hypervisor workloads).
- For fleet monitoring: alert on `WARN_ON_ONCE(is_guest_mode(vcpu) ...)` once
  the fix is deployed — it fires on the precise inconsistent-state condition.
- Audit which tenants are permitted nested virtualization at all; the bug is
  unreachable when nesting is disabled.

## Mitigation

- **Fixed upstream** by commit `ed129ec9057f89d615ba0c81a4984a90345a1684`
  ("KVM: x86: forcibly leave nested mode on vCPU reset"), merged for
  Linux 6.1 and backported to stable trees.
- Distro fixes include Fedora kernel 6.0.11+, and Ubuntu
  `linux-image-5.19.0-1019-kvm` 5.19.0-1019.20 (USN-5950-1). Apply your
  distribution's patched kernel.
- **Workaround:** disable nested virtualization for untrusted guests
  (`modprobe kvm_amd nested=0`, or `/sys/module/kvm_amd/parameters/nested`).
  Nested SVM is the only attack surface for this flaw.

## References

- [NVD: CVE-2022-3344](https://nvd.nist.gov/vuln/detail/CVE-2022-3344)
- [Red Hat Bugzilla 2130278 (CVE-2022-3344)](https://bugzilla.redhat.com/show_bug.cgi?id=2130278)
- [Ubuntu USN-5950-1](https://ubuntu.com/security/notices/USN-5950-1)
- [torvalds/linux commit ed129ec9057f (forcibly leave nested mode on vCPU reset)](https://github.com/torvalds/linux/commit/ed129ec9057f89d615ba0c81a4984a90345a1684.patch)
