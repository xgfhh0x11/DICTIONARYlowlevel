# VMware SVGA 3D guest-to-host (CVE-2017-4901 / RWCTF Station Escape class)

> The general VMware SVGA3D / guestrpc guest-to-host escape class: a guest drives the virtual GPU command pipeline (or the guestrpc/backdoor channel) so unvalidated state corrupts host `vmware-vmx` memory, leaks the binary, and hijacks a host function pointer — exemplified by the Real World CTF 2018 "Station-Escape" heap-overflow chain.

## Mechanism

!!! note
    A type-2 VMware hypervisor emulates the SVGA display/3D adapter and a
    guest↔host RPC channel (`guestrpc`/backdoor) inside the host `vmware-vmx`
    user-space process. The isolation invariant is that all guest-supplied
    state — SVGA3D command/surface parameters and guestrpc message lengths — must
    be validated before the host acts on it. This bug class breaks that: in the
    Station-Escape chain, guestrpc `info-set` lets the guest store arbitrary-sized
    data in the host heap, and a flaw in reply-buffer handling allows a controlled
    **double-free → use-after-free** of the host reply buffer; tcache-style
    allocation then places a chunk over a host function pointer. The result is a
    **guest → host** primitive: leak `vmware-vmx` text to beat ASLR, then take
    `rip`/`rdi` control.

!!! warning
    **CVE attribution caveat:** the item title lists CVE-2017-4901, but that CVE
    is VMware's **drag-and-drop (DnD)** out-of-bounds bug (VMSA-2017-0005), *not*
    an SVGA3D rendering bug. The SVGA3D guest-to-host instances from that era are
    CVE-2017-4902/4903 (Pwn2Own 2017, VMSA-2017-0006). This entry documents the
    SVGA3D/guestrpc escape *class*; treat the specific CVE-to-component mapping per
    the cited advisories rather than the title.

This is the modern successor to [Cloudburst](cloudburst.md) and the substrate for
[SVGA II modern shader exploitation](vmware-svga-ii-3d-modern-shader-exploitation.md).

## Walkthrough

Public, patched material (nafod "Station-Escape" write-up; VMSA-2017-0006).
Conceptual path from the cited source:

1. Open a guestrpc channel; use `info-set` to stash controlled data of controlled
   size in the host vCPU heap (heap grooming).
2. Trigger the reply-buffer mishandling so the buffer at the tracked offset is
   freed twice (`GUESTRPC_CLOSE` plus the buggy path) → controlled UAF.
3. Reallocate over a function-pointer-bearing object; first leak `vmware-vmx`
   text, then place a chunk so a call goes through attacker-controlled state.
4. Gain `rip`/`rdi` control and invoke a host program.

Observable: `vmware-vmx` crash on a failed attempt; anomalous guestrpc/SVGA
command sequences.

!!! warning
    Patched/historical; conceptual reproduction only — no exploit offsets,
    grooming recipe, or shellcode.

## Detection

- Host: `vmware-vmx` crashes correlated with unusual guestrpc/SVGA activity.
- Behavior: a guest issuing out-of-range SVGA geometry or abnormal guestrpc
  `info-set` sizes is anomalous for normal drivers.

## Mitigation

- Apply the relevant VMware advisories (VMSA-2017-0005 for the DnD CVE-2017-4901;
  VMSA-2017-0006 for the SVGA3D CVEs) and stay current.
- Disable 3D acceleration / drag-and-drop / copy-paste where unneeded.
- Sandbox and least-privilege the device-emulation process so a VMX compromise is
  not full host control.

## References

- [nafod: Pwning VMware, Part 1 — RWCTF 2018 Station-Escape](https://nafod.net/blog/2019/12/21/station-escape-vmware-pwn.html)
- [Rapid7: VMSA-2017-0005 / CVE-2017-4901 (drag-and-drop OOB — attribution note)](https://www.rapid7.com/db/vulnerabilities/vmsa-2017-0005-cve-2017-4901-workstation/)
