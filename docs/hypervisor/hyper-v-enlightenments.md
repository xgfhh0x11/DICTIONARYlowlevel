# Hyper-V enlightenments (synthetic MSRs / hypercalls)

> The paravirtualized interface defined by the Hyper-V Top-Level Functional Specification (TLFS): a guest discovers the hypervisor via CPUID leaves `0x40000000`–`0x4000000A`, then opts into synthetic MSRs and a hypercall page to use "exit-less" features that cut VM-exits. Detecting and enumerating these is also a precise hypervisor-fingerprinting surface.

## Mechanism

!!! note "Why it works"
    Pure hardware virtualization makes the guest believe it owns real hardware,
    but many operations (EOIs, TLB shootdowns via IPIs, timer reads) then cost a
    VM-exit each. **Enlightenments** are an explicit, *cooperative* contract: a
    guest that knows it is on Hyper-V can call the hypervisor directly through a
    defined ABI and replace exit-heavy hardware emulation with cheap
    shared-memory or hypercall paths.

    Discovery is via the **hypervisor CPUID leaves** (TLFS feature discovery):

    - `0x40000000` — maximum hypervisor leaf (EAX) and the **vendor ID signature**
      in EBX/ECX/EDX (`"Microsoft Hv"`).
    - `0x40000001` — **interface signature**; Microsoft's hypervisor returns
      `"Hv#1"` (`0x31237648`), which guarantees `HV_X64_MSR_GUEST_OS_ID`,
      `HV_X64_MSR_HYPERCALL`, and `HV_X64_MSR_VP_INDEX` exist.
    - `0x40000002` — hypervisor version/build.
    - `0x40000003` — **feature identification** (which synthetic MSRs/privileges
      are available, e.g. XMM fast hypercall input at bit 4, output at bit 15).
    - `0x40000004` — implementation **recommendations** (e.g. prefer hypercalls
      for TLB flush / APIC).
    - `0x40000005` — implementation **limits** (max VPs/LPs).
    - `0x40000006` — detected hardware features.
    - `0x40000009`/`0x4000000A` — **nested** hypervisor and enlightened-VMX
      features (e.g. the enlightened MSR bitmap is reported in `0x4000000A`).

    The guest then activates the interface through **synthetic MSRs**: it writes
    its identity to `HV_X64_MSR_GUEST_OS_ID` (`0x40000000`), then writes
    `HV_X64_MSR_HYPERCALL` (`0x40000001`) with a guest physical page number and
    the enable bit to map the **hypercall page** — an overlay page whose bytes
    are supplied by the hypervisor so the guest can `CALL` into it regardless of
    the underlying `VMCALL`/`VMMCALL` opcode. Further MSRs expose specific
    enlightenments (each gated by CPUID): `HV_X64_MSR_VP_INDEX` (`0x40000002`),
    the SynIC control/SINT MSRs (`0x40000080`–`0x4000009F`), synthetic-timer MSRs
    (`0x400000B0`–`0x400000B7`), and time MSRs `HV_X64_MSR_TIME_REF_COUNT`
    (`0x40000020`) / `HV_X64_MSR_REFERENCE_TSC` (`0x40000021`).

The same leaves/MSRs that *enable* paravirtualization also *advertise* the
hypervisor — which is why enumerating them is a reliable VM/hypervisor
fingerprint.

## Walkthrough

!!! warning "MSR numbers and the establishment sequence are from the TLFS"
    CPUID leaves, MSR numbers, and the hypercall-page steps below are taken from
    the Microsoft Hypervisor TLFS (hypercall interface + feature discovery) and
    the QEMU Hyper-V enlightenments reference; only stated specifics are used.

**1. Confirm a hypervisor and that it is Hv#1.**

```text
CPUID.1:ECX[31]            -> hypervisor-present bit set
CPUID.0x40000000:EAX       -> max leaf (>= 0x40000005 expected)
CPUID.0x40000000:EBX/ECX/EDX -> "Microsoft Hv"
CPUID.0x40000001:EAX       -> "Hv#1" (0x31237648)
```

**2. Establish the hypercall interface** (TLFS sequence):

```c
wrmsr(HV_X64_MSR_GUEST_OS_ID /*0x40000000*/, encode_os_identity());   // must be non-zero first
val = rdmsr(HV_X64_MSR_HYPERCALL /*0x40000001*/);
if (!(val & 1)) {                      // bit 0 = Enable hypercall page
    gpa_pfn = pick_guest_page();
    wrmsr(HV_X64_MSR_HYPERCALL, (gpa_pfn << 12) | 1);   // bits 63:12 = GPFN, bit 0 = enable
}
// now CALL the start of the hypercall page with inputs in RCX/RDX/R8
```

The hypercall input value in `RCX` packs the call code (bits 15:0), a Fast bit
(16, register vs. memory parameters), and rep count/start fields; `RDX`/`R8` carry
the input/output parameter GPAs; the result comes back in `RAX`. Hypercalls are
only legal from CPL 0 (else `#UD`).

??? example "Enlightenments that remove VM-exits (QEMU `hv-*` view)"
    ```text
    hv-vapic      VP Assist page  -> exit-less (paravirt) APIC EOI
    hv-vpindex    HV_X64_MSR_VP_INDEX (0x40000002)  -> VP identity for hypercalls
    hv-time       REFERENCE_TSC (0x40000021)/TIME_REF_COUNT (0x40000020) -> exit-less time reads
    hv-synic      SynIC MSRs 0x40000080..0x4000009F -> synthetic interrupts
    hv-stimer     STIMERx MSRs 0x400000B0..0x400000B7 -> per-vCPU synthetic timers
    hv-tlbflush   HvCallFlush* hypercalls           -> remote TLB flush without IPIs
    hv-ipi        HvCallSendSyntheticClusterIpi     -> cluster IPI in one hypercall
    hv-evmcs      enlightened VMCS (nested, Intel)  -> faster L0<->L1 nested exits
    hv-emsr-bitmap CPUID 0x4000000A                 -> fewer MSR-bitmap updates (nested)
    ```

Each feature must be *advertised* (CPUID) before a guest uses it; using an
unadvertised facility typically faults (`#UD`).

## Detection

- **Fingerprinting a guest's hypervisor:** read `CPUID.1:ECX[31]` then the
  `0x40000000`/`0x40000001` leaves — the `"Microsoft Hv"` vendor string and
  `"Hv#1"` interface signature positively identify Hyper-V (and KVM/QEMU when it
  impersonates Hyper-V for Windows guests). See
  `cpuid-hypervisor-vendor-id-leaf-probing.md` and
  `cpuid-hypervisor-present-bit-detection.md`.
- **Host-side:** a guest writing `HV_X64_MSR_GUEST_OS_ID` / `HV_X64_MSR_HYPERCALL`
  and mapping a hypercall page is the normal enlightenment handshake; anomalous
  use (e.g. from an unexpected component, or relocating a locked page) is the
  signal of interest.

## Mitigation

- **Anti-fingerprinting (research/red-team):** a hypervisor can present a
  non-Hyper-V (or empty) `0x4000000x` interface to deny the `"Hv#1"` tell, at the
  cost of the Windows guest losing enlightenment performance.
- **Hardening (defender/operator):** treat the hypercall ABI as an attack surface
  — validate hypercall inputs/GPAs (the TLFS requires the input page be mapped and
  readable, output writable, 8-byte aligned, non-page-spanning), enforce CPL-0
  and privilege restrictions, and lock the hypercall-page MSR where appropriate so
  the page cannot be relocated.

## References

- Microsoft Hypervisor Top-Level Functional Specification — Hypercall Interface (GUEST_OS_ID `0x40000000`, HYPERCALL `0x40000001`, hypercall page, input value format) — <https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/hypercall-interface>
- Microsoft TLFS — Feature Discovery (CPUID leaves `0x40000000`–`0x4000000A`, "Microsoft Hv"/"Hv#1") — <https://github.com/MicrosoftDocs/Virtualization-Documentation/blob/main/virtualization/hyper-v-on-windows/tlfs/feature-discovery.md>
- QEMU — Hyper-V Enlightenments (`hv-*` features and their synthetic MSRs / CPUID leaves) — <https://www.qemu.org/docs/master/system/i386/hyperv.html>
