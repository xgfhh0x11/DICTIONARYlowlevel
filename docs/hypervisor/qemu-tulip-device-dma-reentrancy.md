# QEMU Tulip device DMA reentrancy

> Guest-programmed Tulip (DEC 21143) descriptor/buffer addresses that point back at the device's own MMIO region cause QEMU's emulated DMA to re-enter the device write handler recursively, leading to stack exhaustion or memory corruption on the host.

## Mechanism

!!! note "Isolation invariant: DMA must target memory, not device callbacks"
    QEMU emulates a device's bus-master DMA with `pci_dma_read()` / `pci_dma_write()` (ultimately `address_space_read/write`). The implicit invariant is that a device's DMA accesses *guest RAM*. Nothing structurally forbids the programmed DMA address from resolving to **another MMIO region — including the device's own registers**. When that happens, a write performed *from inside* a device's MMIO write handler is dispatched back *into* the same MMIO write handler synchronously, on the same stack.

    The Tulip NIC reads and writes TX/RX descriptors (`tulip_desc_read` / `tulip_desc_write`) and copies frame buffers (`tulip_copy_tx_buffers`, `tulip_copy_rx_bytes`) using guest-supplied descriptor and buffer addresses, **without checking that the destination is not the device's own MMIO address**. A guest that sets the NIC's BAR base (e.g. `0xfebf1000`) and then makes a descriptor's buffer pointer equal to that MMIO base turns one guest-initiated register write into unbounded recursion. This crosses the guest→host isolation boundary because the recursion (and any resulting overflow) executes in the **host** QEMU process, not the guest. The general defensive invariant QEMU later adopted is the per-`MemoryRegion` `mem_reentrancy_guard.engaged_in_io` flag: a device callback already executing must not be re-entered by its own DMA.

## Walkthrough

This bug class is tracked under CVE-2021-3416 (infinite loop / stack overflow in QEMU NIC emulators when DMA loops back through the device) and the Tulip-specific report (GitLab issue #1171). The reproduction path below is conceptual and based on the public issue.

1. Attach a Tulip NIC to the guest: `-device tulip,netdev=n0`. Note its MMIO BAR base from the guest PCI config (the public report uses `0xfebf1000`).

2. From the guest driver, build a TX descriptor whose buffer/next pointer resolves to the device's **own** MMIO base address rather than guest RAM.

3. Kick transmission by writing the transmit-enable bit to the command/status register (CSR6). This enters `tulip_write()`, which calls `tulip_xmit_list_update()` → `tulip_desc_read()` / `tulip_copy_tx_buffers()`.

4. The descriptor/buffer DMA now writes into MMIO, which re-dispatches into `tulip_write()` — re-entering the same handler on the same host stack.

    ??? example "Conceptual re-entry chain (from the public stack trace)"
        ```
        tulip_write()                 # guest write to CSR6 enters MMIO handler
          -> tulip_xmit_list_update()
            -> tulip_desc_read()/tulip_copy_tx_buffers()
              -> pci_dma_write(addr == own MMIO base)
                -> tulip_write()      # synchronous re-entry, no unwind
                  -> tulip_xmit_list_update()
                    -> ... (repeats until the host stack is exhausted)
        ```
        Each cycle pushes another set of frames; the host QEMU process eventually faults with SIGSEGV on stack overflow.

5. Observable result on the host: the QEMU process aborts (DoS). Because intermediate state is corrupted along the way, the more general NIC-loopback variants of this class were also flagged as potentially memory-corrupting.

!!! warning "Historical / patched"
    This is disclosed and fixed material for authorized research, CTF, and defensive testing only. Do not run untrusted guests against unpatched QEMU. The illustrative fragment above shows the *re-entry shape*, not a weaponized end-to-end host code-execution chain.

## Detection

- **Crash signature:** a QEMU SIGSEGV with a backtrace showing the *same* device handler (`tulip_write` / `tulip_xmit_list_update`) repeating many times is the canonical fingerprint of DMA reentrancy stack overflow.
- **Runtime guard tripping:** on patched QEMU, the generic `mem_reentrancy_guard` aborts/short-circuits a callback that re-enters itself; logging when `engaged_in_io` is already set surfaces malicious descriptor loops.
- **Fuzzing:** structured device fuzzing (qtest/libFuzzer harnesses, snapshot greybox fuzzing) that mutates descriptor addresses to alias device BARs reproduces this class quickly. See ../hypervisor/snapshot-based-greybox-hypervisor-fuzzing.md and ../hypervisor/hypercall-fuzzing.md.
- **Guest telemetry:** a guest pointing NIC descriptor base/buffer pointers at MMIO-range physical addresses (BAR windows) instead of RAM is anomalous and detectable from the device model.

## Mitigation

- **Patch:** update to a QEMU release carrying the NIC-loopback reentrancy fixes (CVE-2021-3416 series switched loopback paths to `qemu_receive_packet()`, which detects reentrancy and returns early) and the generic `mem_reentrancy_guard` introduced on `MemoryRegion`, which guards device MMIO callbacks against self re-entry.
- **Defense in depth:** prefer paravirtualized virtio NICs over legacy emulated NICs (Tulip/pcnet/rtl8139) where the device model is not required.
- **Confinement:** run QEMU sandboxed (seccomp `-sandbox on`, dedicated unprivileged uid, SELinux/sVirt) so a crashed/abused device model cannot pivot beyond the VM's own process.
- **Operational:** disable unused emulated NIC models in your machine type; treat host-process crashes from a single guest as a security event, not a stability bug.

## References

- [CVE-2021-3416 — NVD](https://nvd.nist.gov/vuln/detail/cve-2021-3416)
- [Red Hat Bugzilla 1932827 — CVE-2021-3416 QEMU net infinite loop in loopback mode](https://bugzilla.redhat.com/show_bug.cgi?id=1932827)
- [oss-security: CVE-2021-3416 disclosure](https://www.openwall.com/lists/oss-security/2021/02/26/1)
- [QEMU GitLab issue #1171 — tulip DMA reentrancy leads to stack overflow](https://gitlab.com/qemu-project/qemu/-/issues/1171)
