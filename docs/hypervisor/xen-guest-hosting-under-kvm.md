# Xen-guest hosting under KVM (hypercall interception)

> KVM can host Xen PV/HVM guests by emulating the Xen ABI: it owns the hypercall page, intercepts Xen hypercalls out to userspace via `KVM_EXIT_XEN`, and emulates event channels and the shared-info/runstate pages through `KVM_XEN_*` ioctls.

## Mechanism

!!! note
    KVM's Xen emulation (gated by `CONFIG_KVM_XEN`, advertised via
    `KVM_CAP_XEN_HVM`) lets a Xen guest run on a KVM host without Xen. The host
    VMM configures `KVM_XEN_HVM_CONFIG`; KVM then handles the Xen hypercall MSR
    (the index the guest writes to set up its hypercall page, restricted to the
    `[0x40000000, 0x4fffffff]` synthetic range), and with the
    `KVM_XEN_HVM_CONFIG_INTERCEPT_HCALL` flag KVM **fills the hypercall page
    itself** (`VMCALL`/`VMMCALL` stubs) and intercepts hypercalls, delivering them
    to userspace via the `KVM_EXIT_XEN` exit. Because KVM now owns the ABI,
    hypercall decode/dispatch and event-channel handling become an in-kernel
    attack surface — a relevant fuzzing/hardening target. Compare the Xen-native
    ABI in [Xen PV hypercalls](xen-pv-hypercalls.md).

## Walkthrough

From the mainline KVM API documentation (the Xen ABI is documented inside
`Documentation/virt/kvm/api.rst`; there is no separate `x86/xen.rst` in current
mainline).

Hypercall interception loop:

```c
/* On KVM_EXIT_XEN with KVM_EXIT_XEN_HCALL, userspace handles the hypercall */
struct kvm_xen_exit {
#define KVM_EXIT_XEN_HCALL 1
    __u32 type;
    union {
        struct {
            __u32 longmode;
            __u32 cpl;
            __u64 input;       /* hypercall number */
            __u64 result;      /* userspace writes the return value */
            __u64 params[6];   /* hypercall arguments */
        } hcall;
    } u;
};
```

Userspace processes the hypercall, writes `result`, and re-enters `KVM_RUN`.

??? example "Xen state configuration ioctls"
    VM-level `KVM_XEN_HVM_SET_ATTR` (`struct kvm_xen_hvm_attr`):
    `KVM_XEN_ATTR_TYPE_LONG_MODE`, `KVM_XEN_ATTR_TYPE_SHARED_INFO` (GFN of the
    Xen shared_info page; `KVM_XEN_INVALID_GFN` disables),
    `..._SHARED_INFO_HVA`, `..._UPCALL_VECTOR`, `..._EVTCHN` (configures an
    outbound port for intercepting `EVTCHNOP_send`; flags
    `KVM_XEN_EVTCHN_UPDATE`/`_DEASSIGN`/`_RESET`), `..._XEN_VERSION`,
    `..._RUNSTATE_UPDATE_FLAG`.

    vCPU-level `KVM_XEN_VCPU_SET_ATTR` (`struct kvm_xen_vcpu_attr`):
    `..._VCPU_INFO` (+ `_VCPU_INFO_HVA`), `..._VCPU_TIME_INFO`,
    `..._RUNSTATE_*`, `..._VCPU_ID`, `..._TIMER` (event-channel port/priority for
    `VIRQ_TIMER`), `..._UPCALL_VECTOR`. KVM does **not** auto-place `vcpu_info`
    in shared_info — userspace must set it explicitly, since KVM may not know the
    Xen CPU id used to index `vcpu_info[]`.

    Event-channel IRQ routing: `struct kvm_irq_routing_xen_evtchn { __u32 port;
    __u32 vcpu; __u32 priority; }` with `KVM_IRQ_ROUTING_XEN_EVTCHN`, supported
    when `KVM_CAP_XEN_HVM` advertises `KVM_XEN_HVM_CONFIG_EVTCHN_2LEVEL`
    (2-level delivery; FIFO is future work). The `KVM_XEN_HVM_EVTCHN_SEND`
    ioctl delivers event-channel interrupts (and lets KVM intercept e.g.
    `SCHEDOP_poll` to accelerate PV spinlocks — see
    [KVM paravirtualized spinlocks](kvm-paravirtualized-spinlocks.md)).

## Detection

- Emulation is gated by `CONFIG_KVM_XEN` / `KVM_CAP_XEN_HVM`; its presence adds
  in-kernel hypercall decode/dispatch and event-channel send interception as
  surface. KVM may "constantly write" shared_info/vcpu_info, which interacts with
  dirty-logging/migration — anomalies there are observable.

## Mitigation

- Not a vulnerability; hardening posture is input validation in KVM and the VMM
  for intercepted hypercalls (e.g. the MSR-range restriction to
  `[0x40000000, 0x4fffffff]`), and disabling `CONFIG_KVM_XEN` where Xen-guest
  hosting is not needed. The hypercall interface is a recognized fuzzing target.

## References

- "The Definitive KVM (Kernel-based Virtual Machine) API Documentation"
  (`Documentation/virt/kvm/api.rst`, mainline),
  <https://raw.githubusercontent.com/torvalds/linux/master/Documentation/virt/kvm/api.rst>
- Linux commit "KVM: x86/xen: intercept xen hypercalls if enabled",
  <https://github.com/0day-ci/linux/commit/9e109a13c92b207e4edbaf4b8ccb22a32ffcb587>
