# Basebanheimer: Now I Am Become Death, The Destroyer Of Chains

> Komaromy's hardwear.io 2023 research chains a remote MediaTek baseband RCE with a baseband-to-Android pivot through the CP/AP interface, turning "zero click" into a full device compromise.

## Mechanism

!!! note
    Modern phones split work between an **Application Processor (AP)** running
    Android and a **Cellular Processor (CP)** — the baseband — running its own
    RTOS and the cellular protocol stack. The two share memory and exchange
    messages over a kernel-managed interface. On MediaTek devices this is the
    **CCCI** driver (the AP/CP interface) inside the Linux kernel. From the
    Dimensity generation (2021 onward) MediaTek's baseband moved to the
    **nanoMIPS** instruction set (earlier Helio parts used MIPS16e2), which is
    why bespoke tooling — a nanoMIPS decompiler, debugger, and emulator — was
    needed to even analyze the firmware.

    "Basebanheimer" makes two trust boundaries explicit and shows how to cross
    both:

    1. **Radio → baseband (RCE).** The baseband parses network-supplied
       signaling. A malformed message overflows a heap buffer in a parser,
       giving remote code execution on the CP — the same over-trusted-parser
       class as classic baseband attacks, but on a current chipset and reached
       even via VoLTE / IMS signaling (SIP).
    2. **Baseband → Android (pivot).** Because the CP and AP share memory and
       communicate through the CCCI driver, bugs in that driver (out-of-bounds
       read/write on the AP side) let a *compromised baseband* corrupt the
       Android kernel — escaping the modem sandbox.

    Chaining the two converts a "zero click" radio compromise into "zero
    barriers against stealing user data": code on the baseband uses the
    AP/CP-interface bug to reach into the Android kernel, defeating the
    isolation that is supposed to contain a hostile modem.

## Walkthrough

The work was presented at **hardwear.io Netherlands 2023**. The team released
slides, a video of a Samsung baseband exploit running, and **TASZK advisories
with vulnerability details for 11 of the 17 vulnerabilities** found across
MediaTek and Samsung basebands.

Representative MediaTek vulnerabilities from the chain:

- **CVE-2022-21744** — heap buffer overflow in the MediaTek baseband.
- **CVE-2022-21765 / CVE-2022-21769** — out-of-bounds read / write in the
  Linux kernel driver implementing the AP↔CP interface (MediaTek's **CCCI**
  driver). These are the baseband-to-Android pivot primitives.
- **CVE-2023-32888** — heap overflow in the baseband triggered by a malformed
  **VoLTE** message, e.g. a SIP `INVITE` or `MESSAGE` request.

The full chain, conceptually:

1. **Get RCE on the baseband.** A rogue cell (or, for IMS bugs, a malicious
   SIP peer over VoLTE) sends a crafted signaling/VoLTE message that overflows
   a heap buffer in a baseband parser, yielding code execution on the CP.
2. **Establish a foothold.** Running on the nanoMIPS baseband, the attacker
   uses the team's custom emulator/debugger-derived knowledge of layout to
   build a stable read/write and execution primitive in CP memory.
3. **Pivot CP → AP.** From the baseband, the attacker drives the shared
   CCCI/AP↔CP interface to trigger the kernel-side out-of-bounds
   read/write (CVE-2022-21765 / CVE-2022-21769), corrupting Android kernel
   state from the modem side.
4. **Own Android.** With a kernel write reachable from the baseband, the
   isolation between modem and application OS collapses — "the destroyer of
   chains" — and user data becomes accessible.

??? example "Custom tooling built for nanoMIPS"
    Because Dimensity basebands use nanoMIPS, off-the-shelf reverse-engineering
    tools did not apply. The team built a nanoMIPS **decompiler**, **debugger**,
    and **emulator** to analyze the closed-source firmware and develop the
    exploits.

!!! warning
    Authorized research only. Specific CVEs above are vendor-patched; the value
    here is the architecture lesson — a shared-memory CP/AP interface is a
    pivot surface, so a baseband RCE must not be treated as contained.

## Mitigation

MediaTek and device vendors patched the listed CVEs via Android Security
Bulletins. Structural defenses: harden baseband parsers (bounds-checked
length handling on signaling and SIP/VoLTE), validate all data crossing the
CCCI/AP↔CP interface as untrusted, and strengthen CP/AP isolation (IOMMU /
restricted shared-memory windows) so a compromised modem cannot write Android
kernel memory.

## References

- [Basebanheimer: Now I Am Become Death, The Destroyer Of Chains — taszk.io labs](https://labs.taszk.io/articles/post/basebanheimer_hwio/)
- [CVE-2023-32888: MediaTek Baseband Heap Buffer Overflow When Parsing SIP P-Asserted-Identity Header — taszk.io labs](https://labs.taszk.io/blog/post/99_mtk_sip_asserted_identity_heap_overflow/)
- [Full Chain Baseband Exploits, Part 1 — taszk.io labs](https://labs.taszk.io/articles/post/full_chain_bb_part1/)
