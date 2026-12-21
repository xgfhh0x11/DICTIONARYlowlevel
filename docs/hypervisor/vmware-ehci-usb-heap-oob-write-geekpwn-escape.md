# VMware EHCI USB heap OOB write Geekpwn escape (CVE-2022-31705)

> A heap out-of-bounds write in VMware's emulated EHCI (USB 2.0) controller lets a guest admin execute code as the host VMX process — the guest-to-host escape demonstrated at GeekPwn 2022.

## Mechanism

!!! note "Bug class: guest-controlled transfer descriptor overflows a host heap buffer"
    The EHCI (Enhanced Host Controller Interface) is the emulated **USB 2.0**
    controller. Like a real host controller, the device model walks
    guest-defined data structures in guest physical memory — queue heads (QH) and
    queue element transfer descriptors (qTD) — to perform DMA transfers between
    the guest and emulated USB endpoints. Each descriptor carries lengths and
    buffer pointers that the host uses to size copies into its own heap buffers.

    The security invariant is that the device model must validate the total
    transfer length and per-buffer offsets against the host buffer before copying.
    CVE-2022-31705 is a **heap out-of-bounds write**: a guest-controlled length in
    the EHCI transfer path is trusted, so the controller writes past the end of a
    host heap allocation in the VMX process. Because the corruption is in the
    privileged emulator's address space, the guest->host boundary is crossed in
    the write direction, giving a memory-corruption primitive that — after heap
    grooming and a control-flow target — yields code execution as VMX.

    Containment differs by product: on **ESXi** the VMX runs inside a sandbox, so
    a successful write executes *within the VMX sandbox* (CVSS 5.9); on
    **Workstation/Fusion** VMX runs as a normal host process, so the same bug
    means code execution on the host machine itself (CVSS 9.3). This is the same
    structural family as other emulated-USB OOB-write escapes (e.g. xHCI/EHCI
    descriptor over-writes across hypervisors).

## Walkthrough

Reported by Yuhao Jiang and demonstrated at **GeekPwn 2022**. Exploitation
requires **local administrative privileges in the guest** and an emulated USB
2.0 (EHCI) controller attached. Conceptually:

1. Guest kernel-mode code programs the EHCI controller registers and builds a
   QH/qTD chain in guest memory with a transfer length larger than the host
   buffer.
2. The guest starts the schedule; the host EHCI model walks the descriptors and
   performs the transfer.
3. The trusted length drives a copy that overruns a host heap allocation,
   corrupting adjacent VMX heap metadata/objects.
4. With heap grooming to place a useful target after the overflowed buffer, the
   overwrite is converted to control-flow hijack and code execution as VMX.

??? example "Conceptual qTD with an over-large length (illustrative only)"
    ```c
    // Representative shape only; real exploit grooms the heap and picks a target.
    qtd.buffer_ptr[0] = guest_phys;
    qtd.total_bytes   = OVERSIZED_LEN;   // not clamped to host buffer size
    qh.next_qtd       = &qtd;
    ehci_start_schedule();               // host model over-writes host heap
    ```

??? example "Shape of the unchecked transfer copy (conceptual)"
    ```c
    // Host side trusts total_bytes from guest-built descriptors.
    memcpy(host_heap_buf, src, total_bytes);  // total_bytes > sizeof(buf)
    ```

The disclosed material stays at advisory altitude; the fix adds the missing
length validation in the EHCI transfer path.

## Detection

!!! warning "Telemetry signals"
    - **VMX crashes:** `vmware-vmx` heap corruption faults / core dumps correlated
      with USB activity; on ESXi, VMX sandbox crashes or VM panics in
      `vmkernel.log` referencing the USB/EHCI module.
    - **vmware.log:** USB/EHCI controller errors, unexpected controller resets, or
      VMX restart events from a single VM.
    - **Host EDR:** heap-corruption signatures in `vmware-vmx`, or the VMX process
      spawning unexpected children / behaving abnormally after USB activity
      (Workstation/Fusion, where VMX is unsandboxed).
    - **Behavioral:** a guest issuing malformed EHCI descriptor chains with
      oversized transfer lengths — anomalous versus a real USB driver and a strong
      indicator of exploitation.

## Mitigation

!!! note "Patch and hardening"
    - **Patch (per VMSA-2022-0033):** ESXi 8.0 to **ESXi80a-20842819**, ESXi 7.0
      to **ESXi70U3si-20841705**; Workstation 16.x to **16.2.5**; Fusion 12.x to
      **12.2.5** (also covers VMware Cloud Foundation via the ESXi async patches).
    - **Config workaround (remove unused hardware):** per VMware KB87617 (ESXi) /
      KB79712 (Workstation/Fusion), remove the **USB controller** from VMs that do
      not need it — removing the EHCI/USB 2.0 controller eliminates the vulnerable
      device model. Do not attach USB controllers to untrusted VMs.
    - **Defense in depth:** keep hosts patched; treat guest admin as a hostile
      boundary against the emulator.

## References

- [VMSA-2022-0033 (Broadcom/VMware advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23653)
- [Wiz vulnerability database: CVE-2022-31705](https://www.wiz.io/vulnerability-database/cve/cve-2022-31705)
- [Tenable: CVE-2022-31705](https://www.tenable.com/cve/CVE-2022-31705)
