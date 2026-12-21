# AMD ATIDXX64 pixel shader type confusion VMware guest-to-host (CVE-2019-5183)

> A crafted pixel shader drives a type confusion in the AMD Radeon DirectX 11 user-mode driver (`atidxx64.dll`); because VMware forwards the guest's 3D calls to that driver inside the host `vmware-vmx.exe`, it becomes a guest-to-host code-execution primitive.

## Mechanism

!!! note "Why the boundary breaks"
    VMware Workstation exposes a virtual 3D GPU to the guest. The guest's
    Direct3D 11 / pixel-shader work is **not** rendered inside the VM — it is
    forwarded out of the guest and processed by the **host's real graphics
    driver**, `atidxx64.dll`, loaded inside the host `vmware-vmx.exe` process.
    A malformed pixel shader (`ps_4_0`) whose register/loop-condition operations
    are mishandled causes the driver to **exceed the bounds of a C++ vtable** —
    an object's virtual dispatch reads past the valid vtable, so the
    "function pointer" it fetches is actually adjacent string/data
    (CWE-843, type confusion). With attacker-influenced object contents that
    indirect call lands on attacker-controlled data → code execution **in the
    host process**. The crossed invariant: *guest-authored GPU shaders are
    untrusted input, but they are parsed by privileged host driver code* — so a
    memory-safety bug in that driver is a VM-escape (CVSS Scope:Changed, 9.0).

## Walkthrough

Conceptual path reconstructed from the Talos advisory; illustrative, not a
weaponized chain.

1. Run a malicious app inside a VMware guest with 3D acceleration enabled, on a
   host with a vulnerable AMD Radeon driver.

2. Via D3D11 (`CreatePixelShader` + a draw call) submit a crafted `ps_4_0` pixel
   shader whose register/loop operations are malformed to drive the
   out-of-bounds vtable access.

3. The guest shader is forwarded to and compiled/processed by `atidxx64.dll`
   inside host `vmware-vmx.exe`; the type confusion dispatches through an
   out-of-bounds vtable slot.

??? example "Talos crash evidence"
    The advisory shows the faulting indirect call as
    `call qword ptr [rax+200h]`, where the resolved target is ASCII data
    (e.g. bytes `6564616853343675`, `"u64ShaderId"`) rather than a valid code
    pointer — the hallmark of a corrupted/over-read vtable slot.

!!! warning "Also reachable from the web"
    Talos notes the same driver path is *theoretically* reachable from a remote
    website via **WebGL**, which likewise drives shader compilation through the
    driver.

## Detection

- **Host-side:** `vmware-vmx.exe` crash with an access violation on an indirect
  call whose target points into data; WinDbg shows the corrupted vtable
  dispatch in `atidxx64.dll`.
- **Behavioral:** A guest submitting malformed/fuzzer-like pixel shaders that
  fail compilation or crash the renderer is anomalous.

## Mitigation

- **Patch the driver:** AMD fixed this in **Radeon Software Adrenalin 2020
  (driver 20.1.1, Jan 2020)** — Talos confirmed the issue is gone there. Update
  the host AMD Radeon driver to 20.1.1+ and patch VMware Workstation
  (validated with 15.5.1).
- **Reduce surface:** Disable guest 3D acceleration where it is not required.

## References

- [Cisco Talos — TALOS-2019-0964](https://talosintelligence.com/vulnerability_reports/TALOS-2019-0964)
- [Cisco Talos blog — vuln spotlight (AMD/VMware, Jan 2020)](https://blog.talosintelligence.com/vuln-spotlight-amd-vm-jan-2020/)
- [NVD — CVE-2019-5183](https://nvd.nist.gov/vuln/detail/CVE-2019-5183)
