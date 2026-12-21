# VMware XHCI uninitialized memory info leak (CVE-2017-4905)

> Uninitialized memory in VMware's ESXi/Workstation/Fusion XHCI-related host code leaks stale host stack contents back to the guest, disclosing privileged `vmware-vmx` memory (an ASLR-defeating infoleak).

## Mechanism

!!! note "Why the boundary breaks"
    VMware emulates a virtual **XHCI (USB 3.0)** controller and an associated
    "backdoor" guest-host communication channel entirely inside the host
    `vmware-vmx` process. When the host handles certain requests it allocates a
    **stack buffer** that it is expected to fully initialize before copying its
    contents back to the guest. The flaw: on an error/invalid-command path the
    buffer is **not cleared**, so whatever stale bytes were already on the host
    stack (return addresses, pointers, prior locals) are copied out to
    guest-readable memory. The crossed invariant is the classic CWE-908 rule:
    *memory returned to a lower-privilege domain must be initialized before
    use.* Because the leaked bytes include host code/stack pointers, the guest
    can derive the load address of `vmware-vmx`, defeating host ASLR. VMware's
    own advisory text is terse: "ESXi, Workstation, and Fusion have
    uninitialized memory usage. This issue may lead to an information leak."

## Walkthrough

Conceptual reconstruction from the public Keen Lab "A bunch of Red Pills"
writeup and VMSA-2017-0006. Fragments and logic only — not a weaponized chain.

!!! warning "Patched / historical"
    Fixed in 2017 (VMSA-2017-0006). This entry is for understanding and
    detection of the bug class, not for reproduction on supported builds.

1. Guest software issues requests to the emulated controller / backdoor
   channel that cause the host to allocate a response buffer on its stack.

2. The guest sends an **invalid/unsupported command** so the host takes the
   error path. On that path the callback "fails to properly clear the buffer"
   before returning data.

3. The host copies the **uninitialized** stack buffer back into guest-visible
   memory; the guest reads stale host pointers from it.

??? example "Public description of the leak"
    Per the Keen Lab analysis: "A buffer will be allocated on the stack when
    processing the backdoor requests. This buffer should be initialized ...
    But when requesting invalid commands, the callback fails to properly clear
    the buffer, causing the uninitialized content of the stack buffer to be
    leaked to the guest" — enabling a host-ASLR defeat used as the leak half of
    the paired Pwn2Own 2017 escape (its write primitive is CVE-2017-4904).

## Detection

- **Host-side:** No crash is expected — an infoleak is silent by design. Look
  instead for **anomalous guest request patterns**: repeated invalid/unsupported
  backdoor or XHCI commands that exercise the error path, correlated in
  `vmware.log` with USB/XHCI device activity.
- **Pairing signal:** An infoleak is usually the precursor to a write/RCE
  attempt; a `vmware-vmx` crash shortly *after* a burst of malformed XHCI/USB
  requests suggests leak-then-exploit (see CVE-2017-4904).
- **Telemetry:** Guest processes hammering the VMware backdoor interface with
  malformed commands are anomalous for normal workloads.

## Mitigation

- **Patch:** Apply VMSA-2017-0006. Fixed builds: **Workstation 12.5.5**,
  **Fusion 8.5.6**, **ESXi 6.5 = ESXi650-201703410-SG**,
  **ESXi 6.0 U3 = ESXi600-201703401-SG**, **ESXi 5.5 = ESXi550-201703401-SG**.
  VMware lists no workaround other than patching.
- **Config hardening:** Remove the virtual **USB 3.0 / XHCI** controller from
  guests that do not need it to shrink the emulated-device attack surface.
- **Defense in depth:** Treat guests as untrusted; keep host `vmware-vmx`
  current so memory-disclosure primitives cannot be chained into escapes.

## References

- [VMSA-2017-0006 (VMware/Broadcom advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23517)
- [Keen Security Lab — A bunch of Red Pills: VMware Escapes](https://keenlab.tencent.com/en/2018/04/23/A-bunch-of-Red-Pills-VMware-Escapes/)
- [NVD — CVE-2017-4905](https://nvd.nist.gov/vuln/detail/CVE-2017-4905)
