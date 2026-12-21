# VM-exit injection fuzzing (PIO/MMIO/hypercall exits)

> Fuzzing the hypervisor by driving the interfaces that cause VM-exits — port I/O, MMIO, hypercalls, and DMA — so the fuzzer's input lands directly in the host's exit handlers and device-emulation code.

## Mechanism

!!! note
    A guest reaches host code only through events the hardware turns into VM-exits:
    **PIO**/`IN`/`OUT`, **MMIO** (EPT/NPT faults on device regions), **hypercalls**
    (`VMCALL`/`VMMCALL`), privileged instructions, and **DMA** (device reads/writes of
    guest memory). The invariant fuzzers exploit: every byte of host attack surface is
    downstream of one of these exits, and the host *must* validate the guest-controlled
    exit data (port/width/value, GPA/length, hypercall args, DMA descriptors). So
    feeding structured-random inputs through these channels exercises exactly the
    emulation paths where escape bugs live (see
    [VM-exit handler interception](vm-exit-handler-interception.md)). Advanced
    fuzzers go further: rather than execute guest code, they **inject** a synthetic
    PIO/MMIO/hypercall VM-exit, let the hypervisor emulate it, intercept the
    `vmresume`, and immediately inject the next exit — so all fuzz time is spent in the
    hypervisor's emulators.

## Walkthrough

Public references: HYPER-CUBE (NDSS'20), Nyx (USENIX'21), HYPERPILL (USENIX'24).
Conceptual methodology:

1. **Enumerate the interfaces.** Drive guest-side PIO, MMIO writes to device BARs,
   `VMCALL`/`VMMCALL` hypercalls, and DMA descriptor rings — the categories that
   "trigger VM-exit: I/O, hypercall, and privileged instruction".
2. **Generate inputs.** HYPER-CUBE interprets random bytecode to emit high-dimensional
   I/O sequences; Nyx uses fast snapshots + affine-typed structured inputs to respect
   device state machines and get coverage feedback.
3. **Snapshot + replay.** Take a VM snapshot, apply one fuzz input, observe
   crash/coverage, then restore — fast snapshot reload keeps throughput high.
4. **HYPERPILL-style exit injection.** Instead of running guest code, inject a
   PIO/MMIO/hypercall VM-exit, resume the hypervisor, intercept `vmresume`, and inject
   the next exit — fuzzing the hypervisor's emulators directly and (because it works at
   the hardware boundary) across different hypervisors.
5. **Triage** host crashes (QEMU/KVM, etc.) back to the offending exit handler.

Expected observable: host (device-model) crashes/ASAN reports tied to specific
PIO/MMIO/hypercall sequences.

!!! warning
    A research/defensive testing technique. Run only against systems you are
    authorized to test.

## Detection

- This is itself a *detection* (bug-finding) method; operationally, mass malformed
  PIO/MMIO/hypercall traffic from a guest, or repeated device-model crashes, indicates
  fuzzing in progress.

## Mitigation

- Continuously fuzz device models pre-release; validate every guest-controlled exit
  field (port/width, GPA/length, hypercall args, DMA descriptors).
- Sandbox/deprivilege device emulation (sVirt, seccomp) so a found bug is contained;
  minimize the set of intercepted/enabled devices.

## References

- HYPERPILL: Fuzzing for Hypervisor-bugs by Leveraging the Hardware (USENIX Security 2024): https://www.usenix.org/system/files/usenixsecurity24-bulekov.pdf
- Nyx: Greybox Hypervisor Fuzzing using Fast Snapshots and Affine Types (USENIX Security 2021): https://www.usenix.org/system/files/sec21-schumilo.pdf
- HYPER-CUBE: High-Dimensional Hypervisor Fuzzing (NDSS 2020): https://www.ndss-symposium.org/wp-content/uploads/2020/02/23096-paper.pdf
