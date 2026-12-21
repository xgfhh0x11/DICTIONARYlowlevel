# Thunderclap

> A malicious Thunderbolt/PCIe peripheral that emulates a real device defeats OS IOMMU protection through the shared-memory it legitimately needs.

## Mechanism

!!! note
    An IOMMU virtualizes the physical address space into per-device I/O virtual
    address (IOVA) spaces, exposing to a peripheral only the memory it needs —
    analogous to an MMU for processes. Thunderclap shows enabling the IOMMU is **not
    enough**: a malicious peripheral that behaves like a *real, functional* device
    interacts deeply with drivers and OS subsystems (memory allocators, IOMMU
    map/unmap), and those shared-memory interactions leak far more than intended.
    Two structural flaw classes are defined: **spatial** vulnerabilities — the 4 KiB
    page translation granularity exposes adjacent data co-located on the same page —
    and **temporal** vulnerabilities — mappings left open longer than needed expose
    reused memory. By emulating a genuine NIC the device reads/overwrites kernel
    structures (e.g. an `mbuf` free-function pointer) to leak data or hijack control
    flow. PCIe **ATS** can even let the device mark its requests "already translated,"
    bypassing the IOMMU entirely.

## Walkthrough

From Markettos et al., NDSS 2019 (Cambridge / Rice / SRI). The research platform is an
**Arm Cortex-A9 on an Intel Arria 10 FPGA** running a cut-down **QEMU** that emulates
an **Intel 82574L (e1000e) gigabit NIC** — a device with drivers on every OS tested.

1. Attach the FPGA behind a Thunderbolt connector (dock / projector / charger form
   factor); optionally spoof an OS-approved vendor/device ID so a driver attaches.
2. **Baseline mode:** generate arbitrary PCIe memory read/write TLPs and probe the low
   IOVA range for accessible "windows"; on non-IOMMU systems this alone is full
   compromise.
3. **Functional-NIC mode:** run the e1000e model so the driver opens IOMMU windows
   (`mbuf`/`skbuff` rings); emit plausible DHCP/DNS traffic to look legitimate.
4. **Spatial exploit:** read co-located data sharing the same 4 KiB page (VPN cleartext,
   kernel tables).
5. **Temporal exploit:** drop ring-buffer completion updates so the OS keeps a window
   open, then watch reused memory leak new secrets.
6. **Control-flow hijack:** overwrite an exposed kernel function pointer (`mbuf` free
   handler, or a `tcpip.sys` pointer) to redirect execution.
7. **ATS bypass:** if ATS is enabled, set the "already-translated" bit to skip the IOMMU.

??? example "Reported demonstrations (from the paper)"
    - macOS: extracted plaintext from an **IPSec VPN**; got a **root shell** by
      overwriting an `mbuf` free-function pointer (each `mbuf` = 256 bytes).
    - Linux (Fedora 25 / kernel 4.8): rewrote the `nf_nat` dispatch table sharing a
      page with a 2 KiB skbuff; leaked UNIX-socket SSH-agent traffic and VPN cleartext;
      broke KASLR via syscall kernel stacks.
    - Windows: overwrote a `tcpip.sys` pointer with `KeBugCheckEx` (control-flow hijack).
    - Affected: macOS, FreeBSD, Linux (IOMMU-protected) and Windows. "IOMMU bypass
      within seconds."

## Detection

Because the device appears as a genuine peripheral with an approved ID, OS-level device
enumeration does not flag it; the attack window is the few seconds after attach.

## Mitigation

The authors recommend: expose only the minimum data with the most restrictive
permissions; eliminate temporal exposure by fully destroying IOMMU mappings (synchronous
IOTLB invalidation) before memory is reused; enforce per-device IOVA spaces; stop leaking
kernel pointers to devices. Vendor fixes shipped after disclosure include Microsoft
**Kernel DMA Protection** (Windows 10 1803), kernel 4.21 enabling the IOMMU for
Thunderbolt and disabling ATS, and Apple's code-pointer blinding (macOS 10.12.4).

## References

- [Thunderclap (NDSS 2019)](https://www.ndss-symposium.org/ndss-paper/thunderclap-exploring-vulnerabilities-in-operating-system-iommu-protection-via-dma-from-untrustworthy-peripherals/)
- [Thunderclap paper PDF (Cambridge)](https://www.cl.cam.ac.uk/~atm26/pubs/thunderclap-paper-ndss2019.pdf)
- [thunderclap.io project site](https://thunderclap.io)
