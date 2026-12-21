# KVM paravirtualized spinlocks

> A KVM guest/host contract that replaces blind busy-wait spinlocks with HLT-and-kick: a vCPU spinning too long halts (yielding the pCPU back to the host), and the lock releaser wakes it with the `KVM_HC_KICK_CPU` hypercall — avoiding the "lock-holder/waiter preemption" pathology of virtualized spinlocks.

## Mechanism

!!! note
    A native spinlock assumes the lock holder keeps running, so busy-waiting is
    cheap. Under virtualization that assumption fails: the hypervisor may **preempt**
    the vCPU holding a lock, while other vCPUs keep burning their entire time slice
    spinning on a lock that cannot be released until the holder is rescheduled
    (lock-holder preemption / lock-waiter preemption). This wastes pCPU cycles and
    can collapse throughput.

    Paravirtualized spinlocks fix this with a host/guest agreement. The guest detects
    PV-spinlock support (via KVM CPUID features) and switches its `qspinlock`
    slow-path to two PV hooks: `kvm_wait()` and `kvm_kick_cpu()`. When a waiting vCPU
    has spun past a threshold, it executes `HLT`, which VM-exits and lets the host
    deschedule the vCPU instead of spinning. When the lock is handed off, the
    releaser calls `kvm_kick_cpu()`, issuing the **`KVM_HC_KICK_CPU` hypercall
    (number 5)** with the target vCPU's APIC ID, and the host wakes it. A
    `PV_UNHALT` MSR is added to make this state migratable. The invariant: spin time
    is bounded and yielded, so a preempted holder no longer starves waiters.

## Walkthrough

Public references: kernel.org KVM hypercalls doc and LWN PV-spinlock series.
Conceptual flow (guest side):

1. Guest boots and checks KVM PV features for PV-spinlock/`PV_UNHALT` support; if
   present, it wires `pv_lock_ops` to `kvm_wait` / `kvm_kick_cpu`.
2. A vCPU contends on a `qspinlock`. After bounded spinning it calls `kvm_wait()`,
   which executes `HLT`; the resulting VM-exit lets the host run something else on
   that pCPU.
3. The lock owner unlocks and, seeing a halted waiter, calls `kvm_kick_cpu(apicid)`
   which performs:

   ```
   KVM_HC_KICK_CPU (hypercall #5), arg = APIC ID of the halted vCPU
   ```
4. The host wakes the target vCPU, which retries the lock.

Expected observable: under heavy lock contention with oversubscribed vCPUs, PV
spinlocks show far fewer wasted spin-cycles and steadier throughput than the
native (PV-disabled) baseline.

!!! warning
    This is a performance/correctness enlightenment, not a security boundary. But it
    *is* attack surface: the `KVM_HC_KICK_CPU` hypercall and PV-spinlock MSR state
    are guest-reachable host entry points and must validate the supplied APIC ID and
    state, so they belong in the hypervisor's threat model.

## Detection

- Presence: the KVM PV-spinlock CPUID feature bit advertised to the guest and use
  of `KVM_HC_KICK_CPU` exits are directly observable on the host.
- A guest making `KVM_HC_KICK_CPU` calls with invalid/out-of-range APIC IDs is
  anomalous and worth flagging.

## Mitigation

- Hypervisor must bounds-check hypercall arguments (APIC ID) and validate
  PV-spinlock MSR state, especially across live migration.
- Operators can disable PV spinlocks where the workload does not need them to shrink
  guest-reachable surface.

## References

- "Linux KVM Hypercall" (KVM_HC_KICK_CPU). https://docs.kernel.org/virt/kvm/x86/hypercalls.html
- LWN — "kvm: Paravirt-spinlock support for KVM guests." https://lwn.net/Articles/488286/
