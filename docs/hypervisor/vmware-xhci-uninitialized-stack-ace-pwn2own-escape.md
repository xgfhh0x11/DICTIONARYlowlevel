# VMware XHCI uninitialized stack ACE Pwn2Own escape (CVE-2017-4904)

> An uninitialized stack variable in VMware's emulated XHCI controller becomes a write-what-where primitive in the host `vmware-vmx` process, yielding guest-to-host arbitrary code execution (the RCE half of the Pwn2Own 2017 VMware escape).

## Mechanism

!!! note "Why the boundary breaks"
    The virtual **XHCI (USB 3.0)** controller in ESXi/Workstation/Fusion runs in
    the host `vmware-vmx` process. When the controller commits **Device Context**
    changes, it maps the guest physical memory that holds the Device Context into
    the monitor's address space and writes to it. The flaw: that **mapping can
    fail**, leaving a result/destination variable **uninitialized on the stack**;
    the code then "directly uses the result as a destination address for memory
    writing." Because the stale stack value (and the data written) can be
    influenced through guest-controlled Input/Endpoint Context fields, an
    attacker steers *where* and *what* is written — a write-what-where primitive
    in host memory (CWE-908 uninitialized memory → arbitrary write). The crossed
    invariant: *a destination pointer derived from a fallible mapping must be
    validated before it is dereferenced for a host-side write.*

## Walkthrough

Conceptual reconstruction from VMSA-2017-0006, ZDI-17-239, and the public Keen
Lab Pwn2Own 2017 writeup. Logic only — no offsets, gadgets, or copy-paste code.

!!! warning "Patched / historical"
    Demonstrated at Pwn2Own 2017 and fixed the same year (VMSA-2017-0006). On
    ESXi 5.5 the impact was reduced to a guest denial of service. Presented here
    for defender understanding, not reproduction.

1. The guest pairs this bug with an infoleak (**CVE-2017-4905**) to defeat host
   ASLR and learn where `vmware-vmx` is loaded.

2. The guest programs the emulated XHCI controller's Device Context structures
   and drives a Device-Context update whose **guest-memory mapping fails**,
   leaving the host's destination variable uninitialized.

3. The host writes attacker-influenced data through that uninitialized pointer
   (write-what-where), corrupting a chosen host object to redirect control flow
   → arbitrary code execution "under the context of the hypervisor."

??? example "Public root-cause statement"
    Keen Lab: "the mapping could fail and leave the result variable untouched
    ... the code directly uses the result as a destination address for memory
    writing, resulting an uninitialized variable vulnerability." ZDI-17-239:
    "The issue results from the lack of proper initialization of memory prior to
    accessing it. An attacker can leverage this vulnerability to elevate
    privileges and execute arbitrary code under the context of the hypervisor."

## Detection

- **Host-side:** `vmware-vmx` crash (access violation on a write to an
  unexpected/garbage address) correlated in `vmware.log` with **guest XHCI/USB
  Device Context** programming. Heap/stack guard pages or allocator integrity
  checks may flag the wild write.
- **Behavioral:** A guest that programs XHCI Device/Input/Endpoint Contexts in
  malformed ways, especially right after an infoleak burst, is anomalous.
- **Chaining signal:** Look for an infoleak (CVE-2017-4905-style malformed
  backdoor traffic) immediately preceding the crash — the classic leak-then-write
  escape sequence.

## Mitigation

- **Patch:** Apply VMSA-2017-0006. Fixed builds: **Workstation 12.5.5**,
  **Fusion 8.5.6**, **ESXi 6.5 = ESXi650-201703410-SG**,
  **ESXi 6.0 U3 = ESXi600-201703401-SG**, **ESXi 5.5 = ESXi550-201703401-SG**.
  No workaround other than patching is listed.
- **Config hardening:** Remove the virtual **USB 3.0 / XHCI** controller from
  guests that don't require it, eliminating the vulnerable Device-Context path.
- **Defense in depth:** Keep hosts patched so the paired infoleak
  (CVE-2017-4905) cannot supply the ASLR defeat this write primitive relies on.

## References

- [VMSA-2017-0006 (VMware/Broadcom advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23517)
- [ZDI-17-239](https://www.zerodayinitiative.com/advisories/ZDI-17-239/)
- [Keen Security Lab — A bunch of Red Pills: VMware Escapes](https://keenlab.tencent.com/en/2018/04/23/A-bunch-of-Red-Pills-VMware-Escapes/)
- [NVD — CVE-2017-4904](https://nvd.nist.gov/vuln/detail/CVE-2017-4904)
