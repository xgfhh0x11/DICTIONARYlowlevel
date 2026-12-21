# VMware vmxnet3 uninitialized stack info leak (CVE-2018-6982)

> A guest-triggerable use of uninitialized stack memory (CWE-908) in VMware's emulated vmxnet3 paravirtual NIC that leaks host memory into the guest. The information-disclosure sibling of CVE-2018-6981; reported at GeekPwn 2018, fixed in VMSA-2018-0027.

## Mechanism

!!! note
    Like its sibling CVE-2018-6981, this bug lives in the vmxnet3 device backend
    inside the host `vmware-vmx` (VMX) process. The isolation invariant is that
    any host buffer or stack region whose contents are returned to the guest —
    via a DMA write, a descriptor field, or a status word — must be fully
    initialized first, so that no leftover host data crosses the boundary.

    CVE-2018-6982 is a **use-of-uninitialized-resource info leak (CWE-908)**. A
    stack variable or buffer in the vmxnet3 emulation is left partially or fully
    uninitialized on some code path and is then copied back toward the guest.
    Whatever stale host memory occupied that stack region — pointers, prior
    request data, leftover heap addresses — becomes readable by the guest. The
    boundary crossed is **host → guest**: this is disclosure, not corruption, but
    leaked host pointers are exactly what an attacker needs to defeat ASLR and
    weaponize a corruption bug such as CVE-2018-6981.

This is the read-side counterpart to
[VMware vmxnet3 uninitialized stack guest-to-host escape](vmware-vmxnet3-uninitialized-stack-guest-to-host-escape.md)
(CVE-2018-6981); both were fixed together in VMSA-2018-0027.

## Walkthrough

Public, patched issue (VMSA-2018-0027). Conceptual path only:

1. Inside a guest with a vmxnet3 adapter, obtain local administrator (driver-level
   control of the device).
2. Drive the device through the code path that returns data toward the guest —
   e.g. a descriptor/status field or a DMA writeback — on a path where the host
   buffer was not fully initialized.
3. Read back the guest-visible region; bytes that the host failed to initialize
   contain residual host process memory (potential pointers/addresses).
4. Aggregate leaked values to reconstruct host address-space layout, defeating
   ASLR as a precursor to a separate memory-corruption escape.

!!! warning
    Historical/patched, conceptual only. ESXi-only impact (Important); not
    applicable to Workstation/Fusion per the advisory. No offsets or field-level
    detail provided.

## Detection

- Host: this is a silent leak (no crash by itself), so detection relies on
  behavioral signals — a guest exercising unusual vmxnet3 read/status paths or
  repeatedly resetting the adapter to re-trigger the leak.
- `vmware.log` for the VM: repeated vmxnet3 device-state transitions or resets.
- Inventory: enumerate VMs with vmxnet3 on affected ESXi builds; correlate with
  the corruption sibling CVE-2018-6981 (info leak + corruption is the full chain).

## Mitigation

- Apply VMSA-2018-0027 fixes for ESXi: 6.7 (ESXi670-201811401-BG) and
  6.5 (ESXi650-201811301-BG). ESXi 6.0, Workstation, and Fusion are not affected
  by CVE-2018-6982. No workaround other than patching.
- Use a non-vmxnet3 NIC model for untrusted guests where feasible.
- Compiler/OS defense-in-depth: zero-initialize stack buffers and any region
  copied toward the guest (`-ftrivial-auto-var-init=zero`-style hardening), which
  removes whole-class uninitialized-memory disclosure.

## References

- [VMSA-2018-0027 (Broadcom/VMware advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23521)
- [NVD: CVE-2018-6982](https://nvd.nist.gov/vuln/detail/cve-2018-6982)
- [NSFOCUS: CVE-2018-6981 and CVE-2018-6982 threat alert](https://blog.nsfocusglobal.com/threats/vulnerability-analysis/vmware-virtual-machine-escape-vulnerabilities-cve-2018-6981-and-cve-2018-6982-threat-alert/)
- [Zero Day Engineering: VMware ESXi vmxnet3 — from patch to PoC](https://zerodayengineering.com/research/vmware-esxi-vmxnet3-from-patch-to-poc.html)
