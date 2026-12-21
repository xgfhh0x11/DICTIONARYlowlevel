# VMware vmxnet3 uninitialized stack guest-to-host escape (CVE-2018-6981)

> A guest-triggerable use of uninitialized resource (CWE-908) in VMware's emulated vmxnet3 paravirtual NIC: mishandled invalid-DMA emulation leaves a host stack variable uninitialized, which the device backend then uses, leading to memory corruption and code execution in the host `vmware-vmx` process. Reported at GeekPwn 2018, fixed in VMSA-2018-0027.

## Mechanism

!!! note
    vmxnet3 is VMware's paravirtual network adapter, emulated inside the host
    `vmware-vmx` (VMX) process. The guest driver programs device registers and
    DMA descriptor rings that live in guest-controlled memory; the host backend
    reads them and performs the corresponding network/DMA operations on behalf
    of the guest. The isolation invariant is that the host must establish every
    local variable to a known-good state *before* it is used — especially on the
    error path where guest input is malformed.

    CVE-2018-6981 is a **use-of-uninitialized-resource bug (CWE-908)**. When the
    guest supplies an *invalid* DMA address, the host's emulation of that error
    case fails to initialize a stack variable. A later code path consumes that
    stale stack contents as if it were a valid value (e.g. a pointer/length used
    in a subsequent device operation), so attacker-influenced or leftover host
    memory drives a corruption primitive. Because this executes in the host VMX
    process context, the boundary crossed is **guest → host**: on
    Workstation/Fusion this can mean code execution on the host machine
    (CVSS 8.8, `AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H`).

This is the same untrusted-input device-backend class as the
[VMware vmxnet3 integer overflow host code execution](vmware-vmxnet3-integer-overflow-host-code-execution.md),
and it is paired with its sibling info-leak
[VMware vmxnet3 uninitialized stack info leak](vmware-vmxnet3-uninitialized-stack-info-leak.md)
(CVE-2018-6982), both fixed in VMSA-2018-0027.

## Walkthrough

Public, patched issue (VMSA-2018-0027), analyzed publicly from binary patch to
PoC. Conceptual path only — no exploit geometry:

1. Inside a guest with a vmxnet3 adapter, obtain local administrator (driver-level
   control of the device).
2. Use the standard vmxnet3 driver to bring the device into operational state.
3. Program an *invalid* DMA address into device state via a register write, so the
   host stores a bad address that its error handling does not cleanly reject.
4. Issue the specific device-protocol command (via PCI MMIO) that drives the
   vulnerable path; the host consumes the uninitialized stack variable left over
   from the mishandled invalid-DMA case.
5. The resulting memory corruption in the VMX heap is then groomed into control of
   a host object and ultimately host code execution.

!!! warning
    Historical/patched, conceptual only. No precise offsets, struct fields, or
    gadget chains provided. The published analysis is a defensive "patch-to-PoC"
    study of an already-fixed issue.

## Detection

- Host: `vmware-vmx` crashes for a specific VM that correlate with that guest's
  NIC/DMA programming; capture host process crash dumps and EDR fault telemetry.
- `vmware.log` for the affected VM: device reset/error entries around vmxnet3
  immediately preceding a VMX abort.
- Inventory: enumerate VMs configured with a vmxnet3 adapter to scope exposure;
  non-vmxnet3 adapters (e1000/e1000e) are not affected by this issue.
- Anomaly: a guest repeatedly writing invalid DMA addresses then issuing device
  commands is uncharacteristic of a healthy NIC driver.

## Mitigation

- Apply VMSA-2018-0027 fixes: Workstation 14.1.4 / 15.0.1, Fusion 10.1.4 / 11.0.1,
  ESXi 6.7 (ESXi670-201811401-BG), ESXi 6.5 (ESXi650-201811301-BG),
  ESXi 6.0 (ESXi600-201811401-BG). No workaround other than patching.
- Where feasible, use a non-vmxnet3 NIC model for untrusted guests, since only
  vmxnet3-configured VMs are exposed.
- Compiler/OS defense-in-depth: stack-variable zeroing / `-ftrivial-auto-var-init`
  style initialization removes whole-class uninitialized-stack bugs; run device
  emulation sandboxed and least-privileged.

## References

- [VMSA-2018-0027 (Broadcom/VMware advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23521)
- [NVD: CVE-2018-6981](https://nvd.nist.gov/vuln/detail/cve-2018-6981)
- [Tenable: Guest-to-Host Escape (CVE-2018-6981)](https://www.tenable.com/blog/vmware-issues-security-advisory-for-guest-to-host-escape-vulnerability-cve-2018-6981)
- [Zero Day Engineering: VMware ESXi vmxnet3 — from patch to PoC](https://zerodayengineering.com/research/vmware-esxi-vmxnet3-from-patch-to-poc.html)
