# VMware 3D shader out-of-bounds read DoS/info leak (CVE-2019-5521)

> An out-of-bounds read in the VMware pixel-shader path lets a guest with 3D acceleration leak host memory or crash the rendering worldlet.

## Mechanism

!!! note "Bug class: missing bounds validation on guest-supplied shader bytecode"
    VMware's virtual GPU (the SVGA3D device) accepts shader programs and
    rendering state from the guest and translates them so the host graphics
    stack can execute them. The pixel-shader translator walks guest-controlled
    bytecode and indexes into internal arrays (registers, constants, samplers,
    instruction tokens) using fields taken directly from that bytecode.

    The security invariant that must hold is: **every index derived from guest
    data is validated against the real size of the backing buffer before the
    read.** CVE-2019-5521 is a violation of that invariant — a length, register
    number, or token count is trusted without an upper-bound check, so the
    translator reads *past* the end of the guest-controlled allocation. Because
    the read happens inside the host VMX/MKS rendering process, the bytes it
    touches are **host** memory, not guest memory. The guest->host boundary is
    crossed in the *read* direction: data that should never be visible to the
    guest (adjacent heap contents, pointers) can be reflected back through
    rendering results, and a wild read into unmapped memory faults the renderer.

    This is an info-leak / DoS primitive, not a write primitive — it does not by
    itself give code execution, but a leak of host pointers is a classic first
    stage for ASLR defeat in a larger escape chain.

## Walkthrough

The vulnerability requires a VM with **3D graphics enabled** (default on
Workstation/Fusion, off by default on ESXi). At a conceptual level the guest:

1. Initializes the virtual SVGA3D device and a rendering context.
2. Submits a shader/draw command whose embedded size or index field is larger
   than the data actually provided.
3. The host-side shader parser uses that field as a loop bound or array index
   without clamping, reading beyond the allocation.

??? example "Conceptual shape of the unchecked index (illustrative only)"
    ```c
    // Representative pseudo-code of the trusted-length pattern.
    // The real translator validates this after the patch.
    for (i = 0; i < hdr->token_count; i++)   // token_count is guest-controlled
        emit( shader_tokens[i] );            // no check that i stays in-bounds
    ```

??? example "High-level guest-side trigger (conceptual)"
    ```
    open SVGA3D device
    create surface + shader
    define shader with declared length > supplied length
    issue draw call -> host translator over-reads
    observe rendered output / host renderer crash
    ```

A successful over-read either returns adjacent host heap bytes through the
render target (information disclosure) or dereferences an unmapped address,
killing the MKS/rendering thread (denial of service against the host).

## Detection

!!! warning "Telemetry signals"
    - **Host renderer crashes:** repeated `vmware-vmx` / MKS (mouse-keyboard-screen)
      worldlet faults, segfaults in the SVGA3D/shader module, or core dumps
      associated with 3D rendering. On ESXi look for `vmkernel.log` /
      `vmware.log` entries noting renderer or worldlet panics.
    - **vmware.log:** entries referencing SVGA3D, shader compilation failures, or
      MKS poweroff/restart events clustered in time from one VM.
    - **Behavioral:** a low-privilege guest user repeatedly issuing 3D draw calls
      that crash the host renderer — anomalous for a typical workload, and a
      strong indicator of fuzzing or exploitation attempts.
    - EDR on the host: unexpected crash/restart of the VM's VMX child process
      tied to graphics activity.

## Mitigation

!!! note "Patch and hardening"
    - **Patch (per VMSA-2019-0012):** ESXi 6.7 to ESXi670-201904101-SG, ESXi 6.5
      to ESXi650-201903001; Workstation 15.x to **15.0.3** and 14.x to **14.1.6**;
      Fusion 11.x to **11.0.3** and 10.x to **10.1.6**.
    - **Reduce attack surface:** disable 3D acceleration on VMs that do not need
      it (`mks.enable3d = FALSE`). On ESXi the feature is already off by default;
      keep it off unless a workload requires GPU rendering.
    - **Defense in depth:** keep the host graphics stack/drivers updated, since
      the leak can chain into the host display driver path.

## References

- [VMSA-2019-0012 (Broadcom/VMware advisory)](https://www.vmware.com/security/advisories/VMSA-2019-0012.html)
- [Rapid7: VMSA-2019-0012 / CVE-2019-5521 (Workstation)](https://www.rapid7.com/db/vulnerabilities/vmsa-2019-0012-cve-2019-5521-workstation/)
- [Tenable Nessus plugin 127807 (VMSA-2019-0012)](https://www.tenable.com/plugins/nessus/127807)
