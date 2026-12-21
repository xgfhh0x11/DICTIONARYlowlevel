# QEMU NIC loopback DMA-reentrancy infinite loop (CVE-2021-3416)

> In loopback mode, several QEMU NIC emulators re-deliver a transmitted frame back into their own receive path so that reentrant-DMA checks are bypassed, producing an infinite loop / stack overflow that crashes the host QEMU process.

## Mechanism

!!! note "Isolation invariant: transmit must not synchronously re-enter receive on the same device"
    Emulated NICs implement an internal loopback: when the guest programs the device into loopback, a frame the model transmits is fed straight back into the same model's receive routine. The implicit invariant is that delivery is bounded — a transmit produces at most a finite amount of receive work and does not recursively trigger more transmits on the same stack.

    The vulnerable NIC models called the device's own receive function *directly* from the transmit path. In loopback that direct call re-enters the device, and the guard meant to detect reentrant DMA was bypassed, so a single guest-initiated transmit could keep re-delivering frames to itself without unwinding. The result is an unbounded loop / deep recursion that exhausts CPU or the host stack. This crosses the guest→host boundary because the loop runs in the **host** QEMU process. It is the same class as descriptor-loop reentrancy in ../hypervisor/qemu-tulip-device-dma-reentrancy.md and the DMA-reentry family in ../hypervisor/qemu-address-space-map-dma-reentrancy-reentry-into-device.md.

## Walkthrough

Disclosed and patched as CVE-2021-3416: a stack overflow via infinite loop in various QEMU NIC emulators when loopback bypasses reentrant-DMA checks. The fix routes loopback delivery through `qemu_receive_packet()`, which detects reentrancy and returns early instead of recursing. The path below is conceptual, from the public advisory.

1. The guest drives an affected emulated NIC and enables the device's loopback mode via its control registers.

2. The guest kicks a transmit. The model's TX path calls the device's own receive routine directly to "deliver" the looped-back frame.

    ??? example "Conceptual re-entry shape (from the public advisory)"
        ```
        guest enables loopback, kicks TX
          -> nic_transmit()                 # MMIO/TX path
               -> nic_receive(self, frame)  # direct re-entry, guard bypassed
                    -> nic_transmit()        # loops back again, no unwind
                         -> ... (repeats: CPU spin or host stack exhaustion)
        ```

3. Delivery never settles: the device transmits-then-receives-then-transmits on the same stack. The QEMU vCPU thread spins (CPU exhaustion) or the host stack overflows and the process faults (DoS). The advisory scopes impact as guest-triggered CPU consumption or a host QEMU crash.

!!! warning "Historical / patched"
    For authorized defensive research and regression testing only. The fragment shows the *re-entry shape*, not a weaponized chain. Do not run untrusted guests against unpatched QEMU.

## Detection

- **Crash signature:** a QEMU SIGSEGV whose backtrace shows the same device's transmit and receive functions alternating many times is the canonical stack-overflow fingerprint.
- **CPU anomaly:** a single guest pinning a vCPU thread at 100% with no forward progress, correlating with the guest enabling NIC loopback, is a softer but earlier signal.
- **Runtime guard tripping:** on patched QEMU, `qemu_receive_packet()` detects the reentrant delivery and returns early; logging that early-return surfaces malicious loopback attempts.
- **Fuzzing:** structured net-device fuzzing that toggles loopback and kicks TX reproduces this class quickly. See ../hypervisor/hypercall-fuzzing.md.

## Mitigation

- **Patch:** update to a QEMU release carrying the CVE-2021-3416 series, which switched loopback delivery to `qemu_receive_packet()` (reentrancy-aware) across the affected NIC models.
- **Defense in depth:** prefer paravirtualized virtio-net over legacy emulated NICs where the emulated model is not required; disable unused NIC models in the machine type.
- **Confinement:** run QEMU sandboxed (`-sandbox on` seccomp, unprivileged uid, SELinux/sVirt) so an abused device model cannot pivot beyond the VM's process.
- **Operational:** treat a guest-induced host QEMU crash or runaway vCPU as a security event, not a stability bug.

## References

- [CVE-2021-3416 — NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-3416)
- [Red Hat Bugzilla 1932827 — CVE-2021-3416 QEMU net infinite loop in loopback mode](https://bugzilla.redhat.com/show_bug.cgi?id=1932827)
- [oss-security: CVE-2021-3416 disclosure](https://www.openwall.com/lists/oss-security/2021/02/26/1)
