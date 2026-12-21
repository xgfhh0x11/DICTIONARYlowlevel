# VMware e1000/e1000e out-of-bounds write (CVE-2019-5524)

> An out-of-bounds write in VMware's emulated e1000/e1000e network adapter lets a guest corrupt host memory (potential host code execution, more often guest DoS).

## Mechanism

!!! note "Bug class: trusted descriptor/length in an emulated NIC DMA path"
    The e1000 / e1000e are widely-emulated Intel gigabit NIC models. The device
    model in the hypervisor reads **transmit/receive descriptors** from guest
    physical memory; each descriptor carries lengths, offsets, and feature flags
    (including TCP/IP segmentation-offload and checksum-offload parameters) that
    tell the host how to assemble or split packets.

    The security invariant is that the device model must validate every
    guest-supplied descriptor field against the size of the host-side packet
    buffer before copying into it. CVE-2019-5524 is an **out-of-bounds write**:
    a guest-controlled length/offset in the e1000 packet-processing path is used
    without an adequate bound, so the emulator writes past the end of a host
    buffer. The write happens inside the host VMX process, so the guest->host
    boundary is crossed in the *write* direction — the most dangerous kind,
    because controlled host-memory corruption can be steered toward host code
    execution. In practice many such NIC over-writes land in adjacent emulator
    state and crash the device model first, which is why VMware rated the most
    likely outcome a denial of service while still warning that host code
    execution is possible.

    This is the same structural weakness seen in other emulated-NIC bugs
    (e.g. QEMU e1000/e1000e segmentation-offset over-writes): segmentation/offset
    arithmetic that the host trusts from the guest.

## Walkthrough

The bug is reached purely by driving the virtual NIC from the guest; no special
host privilege is needed beyond running inside the VM. Conceptually:

1. The guest's NIC driver (or attacker code) programs a transmit/receive
   descriptor with a length, offset, or offload parameter that exceeds the host
   buffer the emulator will use.
2. The guest rings the device doorbell, causing the host e1000 model to process
   the descriptor.
3. The host copies/assembles the packet using the trusted size and writes past
   the end of its buffer — corrupting adjacent VMX heap state.

??? example "Conceptual descriptor with an over-large length (illustrative only)"
    ```c
    // Representative shape; real exploitation tunes offload/offset fields.
    desc.buffer_addr = guest_phys;
    desc.length      = OVERSIZED_LEN;   // not clamped to host buf size
    desc.cmd        |= TXD_CMD_TSE;     // segmentation offload path
    ring_tx_doorbell();                 // host model over-writes host buffer
    ```

??? example "Shape of the unchecked copy (conceptual)"
    ```c
    // Host side trusts an offset+len derived from the descriptor.
    memcpy(pkt_buf + off, src, len);    // off+len can exceed sizeof(pkt_buf)
    ```

The disclosed material describes the bug at the advisory level; the fix adds the
missing bounds check in the e1000 packet path.

## Detection

!!! warning "Telemetry signals"
    - **VMX crashes:** `vmware-vmx` access violations / core dumps correlated with
      network activity; on ESXi, VM panics or worldlet crashes in `vmkernel.log`
      tied to the virtual NIC.
    - **vmware.log:** errors from the e1000/e1000e device model, repeated NIC
      resets, or VM power-off events from one VM.
    - **Guest DoS:** the guest network stack repeatedly hanging/resetting can
      itself be a symptom, since the most common outcome is device-model failure.
    - **Behavioral:** a guest issuing malformed TX/RX descriptors with oversized
      lengths or unusual TSO/checksum-offload combinations — anomalous versus a
      normal driver and a sign of fuzzing/exploitation.

## Mitigation

!!! note "Patch and hardening"
    - **Patch (per VMSA-2019-0005):** Workstation 15.x to **15.0.4** and 14.x to
      **14.1.7**; Fusion 11.x to **11.0.3** and 10.x to **10.1.6**.
    - **Config hardening:** prefer the paravirtual **VMXNET3** adapter over the
      emulated **e1000/e1000e** for VMs that do not require Intel NIC emulation —
      this removes the vulnerable device model from the attack surface. Remove
      virtual NICs that are not in use.
    - **Defense in depth:** keep guests on patched hypervisors; treat untrusted
      guests as hostile to the host networking emulation.

## References

- [VMSA-2019-0005 (Broadcom/VMware advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23550)
- [Tenable Nessus plugin 123516 (VMSA-2019-0005, Workstation)](https://www.tenable.com/plugins/nessus/123516)
- [Allele Security: ASA-2019-00165 (e1000 OOB write)](https://allelesecurity.com/asa-2019-00165/)
