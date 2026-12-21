# QEMU intel-hda stack OOB write (CVE-2021-3611)

> A malicious guest can make the emulated Intel HD Audio controller re-enter its own command processor through DMA, exhausting the host stack and crashing QEMU (guest-to-host DoS).

## Mechanism

!!! note "Bug class: unbounded DMA reentrancy / recursion through device MMIO"
    The Intel HDA controller processes a guest-programmed Command Output Ring
    Buffer (CORB) in `intel_hda_corb_run()`. Running the ring involves DMA: the
    device reads/writes guest physical memory via helpers like `ldl_le_dma()` /
    `stl_le_pci_dma()`. The **invariant that breaks** is that a device's DMA
    target is assumed to be ordinary RAM, so a DMA access cannot synchronously
    re-enter device emulation.

    On a modern QEMU the address a device DMAs to is resolved through the global
    memory map, which **includes MMIO regions — including the HDA controller's
    own registers.** A guest can program the CORB/response DMA pointers so that a
    DMA write performed while processing the ring lands back inside the HDA MMIO
    window. That MMIO write synchronously re-invokes the HDA register-write
    handler, which kicks `intel_hda_corb_run()` again — recursively, with no
    depth bound.

    Each recursion adds C stack frames on the host. Because the guest controls
    the aliasing and can keep the loop going, the recursion runs until the host
    thread's stack is exhausted, producing a stack overflow (SIGSEGV). The
    boundary is crossed because **guest-controlled DMA addresses steer host
    control flow into unbounded self-recursion** — a classic device DMA
    reentrancy flaw, here landing as a stack OOB rather than a heap corruption.

## Walkthrough

Conceptual reproduction based on the public GitLab issue and ASAN trace.

1. The guest configures the HDA controller and points its CORB/response DMA
   region at an address that aliases back into the controller's own MMIO range.

2. Starting the CORB engine causes the device to "process commands," but each
   DMA write-back re-triggers command processing.

??? example "Conceptual recursion (logical fragments, not an exploit)"
    ```text
    intel_hda_corb_run()
      -> ldl_le_dma()/stl_le_pci_dma()   # DMA touches guest "memory"
        -> address resolves to HDA MMIO  # alias back into own registers
          -> intel_hda_mmio_write()      # synchronous device write handler
            -> intel_hda_corb_run()      # re-entered, deeper stack frame
              -> ... (repeats until host stack is exhausted)
    ```

3. After hundreds of frames the host stack overflows. ASAN/debug builds report
   `AddressSanitizer: stack-overflow` with a long repeating frame pattern
   through `intel_hda_corb_run` and the DMA/physical-memory translation layer.

!!! warning "Reentrancy is the real bug, not any single function"
    The flaw is structural: the same emulation path can be re-entered through a
    side effect (DMA) it performs. This is the same root cause family as other
    QEMU DMA-reentrancy issues, where a device's own access loops back into the
    device model.

The fix (shipped by QEMU 7.0.0) is part of the broader DMA-reentrancy hardening:
device models guard against being synchronously re-entered through DMA so the
recursive loop is broken before the stack is consumed.

## Detection

!!! note "Host and telemetry signals"
    - **Crash signature:** QEMU SIGSEGV with a very deep call stack composed of
      a repeating `intel_hda_corb_run` cycle — distinctive versus a normal
      single-frame fault.
    - **ASAN builds:** `AddressSanitizer: stack-overflow` triggered in the
      physical-memory/`memcpy` path under HDA command processing.
    - **Behavioural anomaly:** a guest programming HDA CORB/RIRB DMA base
      registers to point at PCI MMIO BAR ranges (rather than RAM) is abnormal;
      DMA descriptors aliasing device MMIO are a strong reentrancy indicator.
    - **Fuzzing parity:** this class is routinely surfaced by `qtest`/libfuzzer
      device harnesses — the same harnesses make good regression detectors.

## Mitigation

!!! note "Remediation"
    - **Patch:** upgrade to QEMU 7.0.0 or later (or a distro backport, e.g.
      RHEL/SUSE updates) that includes the intel-hda DMA reentrancy fix.
    - **Reduce attack surface:** omit the `intel-hda`/`hda` audio device from
      guests that do not need audio; prefer no emulated sound card on servers.
    - **Compiler/OS defenses:** stack overflow is caught (turned into a clean
      abort) by guard pages; building QEMU with stack protections and running
      under ASAN in test fleets helps catch regressions early.
    - **Confinement:** run QEMU with `-sandbox on` (seccomp) and
      SELinux/AppArmor so a crash is contained and attributable to one tenant.

## References

- [QEMU GitLab issue #542 — Stack-overflow in ldl_le_dma through intel-hda](https://gitlab.com/qemu-project/qemu/-/issues/542)
- [SUSE CVE-2021-3611](https://www.suse.com/security/cve/CVE-2021-3611.html)
- [Ubuntu CVE-2021-3611](https://ubuntu.com/security/CVE-2021-3611)
- [NVD CVE-2021-3611](https://nvd.nist.gov/vuln/detail/CVE-2021-3611)
- [Related primitive: stack-buffer-overflow](../primitive/stack-buffer-overflow.md)
- [Related: QEMU MemoryRegionOps NULL deref MMIO (CVE-2020-15469)](qemu-memoryregionops-null-deref-mmio.md)
