# VP_INDEX enlightenment (HV_X64_MSR_VP_INDEX)

> Hyper-V synthetic MSR `HV_X64_MSR_VP_INDEX` (0x40000002): a guest reads its virtual-processor index so it can name itself/other VPs in hypercalls — also a reliable hypervisor-presence detection signal.

## Mechanism

!!! note
    Under Hyper-V a virtual processor is identified by the tuple
    `partition ID` + `processor index`. The VP index (`typedef UINT32
    HV_VP_INDEX`) is assigned at VP creation and is fixed for the VP's lifetime.
    It is the canonical identity a guest uses to refer to itself or target other
    VPs in hypervisor interfaces — and it is **distinct from the local APIC ID**.
    On x64 a guest reads it via `RDMSR` of the synthetic MSR
    `HV_X64_MSR_VP_INDEX = 0x40000002`; on ARM64 the equivalent is the read-only
    `HvRegisterVpIndex` synthetic register read via `HvCallGetVpRegisters`.
    Advertising the Hyper-V interface signature (CPUID leaf `0x40000000` returning
    "Microsoft Hv") implies `HV_X64_MSR_GUEST_OS_ID`, `HV_X64_MSR_HYPERCALL`, and
    `HV_X64_MSR_VP_INDEX` are implemented.

The VP index is required by enlightenments that must name a specific VP: SynIC,
synthetic timers, and TLB-flush/IPI hypercalls (e.g. `HvCallFlushVirtualAddressSpace`,
`HvCallNotifyLongSpinWait`). Two sentinel values are defined:
`HV_ANY_VP` = `(HV_VP_INDEX)-1` (0xFFFFFFFF) and `HV_VP_INDEX_SELF` =
`(HV_VP_INDEX)-2` (0xFFFFFFFE).

See [Hyper-V enlightenments](hyper-v-enlightenments.md) and
[synthetic cluster IPI hypercall](synthetic-cluster-ipi-hypercall.md) for the
interfaces that consume the VP index.

## Walkthrough

From the TLFS (Virtual Processor properties). Reading the current VP's index:

```asm
; Read HV_X64_MSR_VP_INDEX
mov     ecx, 0x40000002
rdmsr                       ; EDX:EAX <- HV_VP_INDEX (high dword zero)
; EAX now holds the 32-bit VP index of the executing VP
```

The guest then uses that value — or `HV_VP_INDEX_SELF` (0xFFFFFFFE) / `HV_ANY_VP`
(0xFFFFFFFF) — when filling VP-set / target fields of subsequent hypercalls.

??? example "Hypervisor-presence probe (anti-VM relevance)"
    The MSR range `0x40000000`–`0x4FFFFFFF` is hypervisor-reserved. A successful
    `RDMSR 0x40000002` (together with the "Microsoft Hv" vendor string at CPUID
    `0x40000000`) indicates Hyper-V enlightenment exposure — a common VM/hypervisor
    detection signal. Compare
    [CPUID hypervisor present-bit detection](cpuid-hypervisor-present-bit-detection.md)
    and [CPUID hypervisor vendor-ID leaf probing](cpuid-hypervisor-vendor-id-leaf-probing.md).

## Detection

- The MSR read itself is a detection *tool* (anti-VM): defenders emulating a
  hypervisor must decide whether to expose the `0x40000000`–`0x4FFFFFFF` synthetic
  range, since its presence is a fingerprint.
- On the hypervisor/emulator side, VP-index validation is an attack surface: KVM's
  Hyper-V emulation enforces `vp_index < KVM_MAX_VCPUS`, underscoring that
  guest-supplied VP indices in hypercalls must be range-checked.

## Mitigation

- Not a vulnerability in itself; the relevant hardening is **input validation** in
  the hypervisor/emulator for any hypercall that accepts a VP index (reject
  out-of-range indices), and a deliberate fingerprinting posture for tools that
  wish to hide virtualization.

## References

- Microsoft, "Virtual Processor" (Hyper-V TLFS),
  <https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/vp-properties>
