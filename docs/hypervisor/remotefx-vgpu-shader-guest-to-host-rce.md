# RemoteFX vGPU shader guest-to-host RCE (CVE-2020-1032)

> A crafted shader passed from a Hyper-V guest through RemoteFX vGPU is processed with insufficient validation on the host, allowing guest-to-host remote code execution — part of an architectural flaw that led Microsoft to remove the feature.

## Mechanism

!!! note "Why the boundary breaks"
    RemoteFX vGPU let a Hyper-V guest share the host's physical GPU. To do that,
    rendering work — including **shaders and graphics command streams** — flowed
    from the guest, across the VM boundary, into host-side code (the RemoteFX
    user/kernel stack and the graphics driver, `dxgkrnl`) that ultimately drove
    the real GPU. That host code **parsed and acted on guest-authored shader
    data** while trusting its structure.

    The flaw class is **failure to validate untrusted input at a trust
    boundary** (CWE-20): a guest is, by design, untrusted, yet its shader bytes
    were consumed by privileged host components. A specially crafted shader could
    drive the host parser into a memory-unsafe state (out-of-bounds access /
    corruption) and achieve code execution **on the host**. The violated
    invariant is that **every byte crossing the VM boundary into the host
    graphics stack must be fully validated before use** — the guest must never be
    able to influence host control flow or memory layout through it. Microsoft
    characterized these issues as **architectural** rather than a single bug,
    which is why the response was to remove the feature rather than patch one
    parser. This is the same guest-to-host RCE pattern seen in GPU/shader paths
    of other hypervisors —
    [amd-atidxx64-pixel-shader-type-confusion-vmware-guest-to.md](amd-atidxx64-pixel-shader-type-confusion-vmware-guest-to.md),
    [vmware-svga-3d-shader-heap-buffer-overflow.md](vmware-svga-3d-shader-heap-buffer-overflow.md) —
    and the broader Hyper-V boundary class in
    [hyper-v-input-validation-guest-to-host-rce.md](hyper-v-input-validation-guest-to-host-rce.md).

## Walkthrough

High-level conceptual reconstruction from the public Microsoft advisory and KB;
no exploit details.

1. A VM is configured with a RemoteFX 3D video adapter, so the guest has a path
   to submit graphics work (shaders, command streams) to the host GPU stack.
2. An authenticated user inside the guest crafts a **malicious shader** whose
   structure is valid enough to reach the host parser but violates assumptions
   the host code makes about sizes/types/offsets.
3. The host RemoteFX/graphics components (including `dxgkrnl`) process the shader
   without sufficient validation, entering a memory-unsafe state.
4. The corruption is steered into **code execution on the Hyper-V host** —
   crossing the guest-to-host boundary. CVE-2020-1032 is one of a cluster
   (CVE-2020-1036, -1040, -1041, -1042, -1043) of "Hyper-V RemoteFX vGPU Remote
   Code Execution Vulnerability" entries with the same root.

??? example "Boundary-validation shape (conceptual)"
    The defect is conceptual, not a single line: host code consumes
    guest-authored shader data with assumptions the guest controls.

    ```text
    guest ──(RemoteFX vGPU channel)──► host RemoteFX stack / dxgkrnl
                                       └─ parse shader, trusting sizes/types
                                          └─ crafted shader -> OOB / corruption
                                             -> code execution ON THE HOST
    ```

    > "A remote code execution vulnerability exists when Hyper-V RemoteFX vGPU on
    > a host server fails to properly validate input from an authenticated user
    > on a guest operating system." — Microsoft Security Update Guide,
    > CVE-2020-1032

## Detection

- **Host integrity / crash signals:** Unexpected faults or crashes in the host
  graphics stack (`dxgkrnl`, RemoteFX components) on a Hyper-V host running VMs
  with RemoteFX 3D adapters; capture via WER/crash dumps and kernel event logs.
- **Configuration inventory:** Presence of RemoteFX 3D video adapters on VMs is
  itself the exposure indicator — enumerate hosts/VMs that still have the
  feature enabled.
- **EDR on the host:** Anomalous child processes, token/privilege changes, or
  driver-level activity on the Hyper-V parent partition correlated with guest
  graphics workloads.

## Mitigation

- **Remove the feature (primary fix):** Microsoft did not issue a parser patch;
  the July 14, 2020 updates **disable** RemoteFX vGPU and the April 13, 2021
  updates **remove** it. Install these updates and **remove RemoteFX 3D video
  adapters** from affected VMs (a VM with one will fail to start after the
  update otherwise).
- **Use a supported alternative:** For GPU acceleration on Windows Server 2016+,
  use **Discrete Device Assignment (DDA)** instead of RemoteFX vGPU.
- **Minimize boundary trust:** As a general principle, do not expose untrusted
  guests to host-side parsers of complex guest-authored data (shaders, command
  buffers) unless that data is fully validated and the component is sandboxed.

## References

- [Microsoft Security Update Guide — CVE-2020-1032](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-1032)
- [Microsoft KB4570006 — Update to disable and remove the RemoteFX vGPU component in Windows](https://support.microsoft.com/en-us/topic/kb4570006-update-to-disable-and-remove-the-remotefx-vgpu-component-in-windows-bbdf1531-7188-2bf4-0de6-641de79f09d2)
- [NVD — CVE-2020-1040 (related RemoteFX vGPU RCE)](https://nvd.nist.gov/vuln/detail/CVE-2020-1040)
- [Tenable — Microsoft Hyper-V RemoteFX vGPU Multiple Vulnerabilities](https://www.tenable.com/plugins/nessus/162570)
