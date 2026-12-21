# Linux KVM nested VMX preemption-timer UAF (CVE-2019-7221)
> CVE-2019-7221: KVM's emulation of the VMX preemption timer leaves an `hrtimer` armed after a vCPU/VM is torn down, yielding a use-after-free that a local guest-controlling user can drive toward host code execution.

## Mechanism

!!! note "Bug class: lifetime mismatch between a kernel timer and the object it serves"
    The isolation boundary at risk is **guest/VM-owner -> L0 host kernel**. KVM
    emulates the Intel VMX **preemption timer** by backing it with a kernel
    high-resolution timer (`hrtimer`) attached to a vCPU. The invariant that is
    broken is simple: *every armed `hrtimer` must be cancelled before the memory
    it points into is freed*.

    When a guest configures nested VMX so that the preemption timer is started,
    an `hrtimer` is queued whose callback dereferences vCPU/VMX state. If the
    teardown path (vCPU destroy / VM close) does not unconditionally cancel that
    timer, the callback can fire **after** the associated structure is freed.
    The result is a classic [use-after-free](../primitive/use-after-free.md): a
    kernel timer interrupt walks freed, attacker-influenced memory. Combined
    with the sibling info-leak (CVE-2019-7222), this UAF was the corruption
    primitive in the Project Zero-era KVM escape chain.

    Because the timer callback runs in softirq/timer context with kernel
    privileges, a controlled UAF here is far more than a crash: it is a write/
    control-flow primitive inside L0.

## Walkthrough

High-level, conceptual reproduction drawn from the public advisory and fix:

1. A local user with access to the KVM device (e.g. a VM with nested VMX, or a
   process able to issue `KVM_RUN`) programs the guest VMCS so the **VMX
   preemption timer** is enabled with a chosen tick value.
2. KVM arms the backing `hrtimer` for that vCPU.
3. The user races teardown — destroying the vCPU or closing the VM — against
   the still-pending timer, so the callback fires against memory that the
   destroy path has already released.
4. By shaping the freed allocation (heap grooming), the dangling timer callback
   operates on attacker-influenced contents, turning the UAF into a usable
   corruption primitive in L0.

The upstream fix ensures the preemption-timer `hrtimer` is cancelled on the
relevant teardown/exit path so the callback can never outlive its object.

??? example "Representative shape of the fix (arch/x86/kvm/vmx)"
    ```c
    /* On vCPU teardown / VMX uninit, the backing hrtimer MUST be cancelled
     * before any vCPU/VMX state it references can be freed. */
    hrtimer_cancel(&vmx->nested.preemption_timer);
    ```

!!! warning "Illustrative fragment"
    The snippet is a conceptual representation of the patch intent, not a
    verbatim copy. Consult the cited kernel.org commit for exact lines.

## Detection

- Host kernel **oops / use-after-free reports in KVM timer paths** — KASAN
  "use-after-free" splats whose backtrace passes through `hrtimer` expiry and
  KVM VMX preemption-timer code are the clearest signal.
- Crashes correlated with guests that **enable nested virtualization** and
  exercise the VMX preemption timer, especially around vCPU/VM destruction.
- Telemetry: alert on repeated short-lived VM create/destroy churn from a
  single tenant combined with KVM-originated kernel faults — characteristic of
  a teardown race being brute-forced.
- A KASAN-enabled debug kernel on a canary host makes this class observable
  before it is weaponized.

## Mitigation

- **Fixed upstream** in Linux 4.20.x / 5.0 (commit
  `ecec76885bcfe3294685dc363fd1273df0d5d65f`); apply your distribution's
  patched kernel (Red Hat, Ubuntu, Debian, SUSE all shipped updates).
- Restrict access to `/dev/kvm` to trusted users/services; the bug is only
  reachable by a principal that can drive KVM ioctls.
- Where nested virtualization is not required, **disable it**
  (`kvm_intel nested=0`) to remove the nested-VMX preemption-timer surface.
- Build/run with **KASAN** on test hosts to catch regressions of this UAF
  class early.

## References

- [NVD: CVE-2019-7221](https://nvd.nist.gov/vuln/detail/CVE-2019-7221)
- [kernel.org commit ecec76885bcf (KVM preemption-timer UAF fix)](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=ecec76885bcfe3294685dc363fd1273df0d5d65f)
- [Google Project Zero issue 1760](https://bugs.chromium.org/p/project-zero/issues/detail?id=1760)
