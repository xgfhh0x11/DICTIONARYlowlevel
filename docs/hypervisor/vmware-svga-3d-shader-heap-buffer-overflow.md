# VMware SVGA 3D shader heap buffer overflow

> A guest-to-host heap buffer overflow in VMware's SVGA3D shader-processing path: malformed shader bytecode whose declared sizes/indices exceed the host allocation corrupts the `vmware-vmx` heap. The recurring SVGA shader bug class (e.g. CVE-2017-4924; revisited as CVE-2024-22268).

## Mechanism

!!! note
    When a guest submits shader bytecode via SVGA3D commands, the host shader
    translator allocates heap buffers sized from fields *inside the guest
    bytecode* (constant-buffer lengths, instruction/token counts, register
    indices). The invariant is that the parser must validate each size/index
    against the real allocation before writing. The shader-heap-overflow class
    breaks this: a declaration such as `dcl_immediateConstantBuffer` /
    `VGPU10_OPCODE_CUSTOMDATA` carries a length larger than the buffer the host
    reserved, so the copy writes controlled bytes into adjacent host heap chunks —
    a **guest → host** out-of-bounds write. Distinct from the stack-array case in
    [SVGA II modern shader exploitation](vmware-svga-ii-3d-modern-shader-exploitation.md),
    this entry focuses on the heap-overflow primitive specifically.

## Walkthrough

Public, patched material (Comsecuris SVGA shader write-up; VMSA-2017-0006;
recurrence VMSA-2024-0010 / CVE-2024-22268). Conceptual path:

1. From a guest 3D app, emit shader bytecode through the SVGA3D FIFO.
2. Set an immediate-constant-buffer / custom-data length larger than what the host
   translator allocates for it.
3. The host copies the guest-supplied shader data past the heap chunk.
4. Heap grooming positions a target object after the chunk so the overflow yields
   a useful corruption (pointer/length field) toward host code execution.

Observable: `vmware-vmx` crash on malformed shader submission.

!!! warning
    Patched/historical. Conceptual; no working bytecode or host heap layout
    provided. CVE-2024-22268 requires 3D graphics enabled on the VM.

## Detection

- Host: `vmware-vmx` heap-corruption crashes tied to shader/FIFO traffic.
- Config: VMs with 3D acceleration enabled are the attack surface.

## Mitigation

- Patch to the fixed VMware builds (VMSA-2017-0006 for CVE-2017-4924;
  VMSA-2024-0010 for CVE-2024-22268) and keep current.
- Disable 3D acceleration where unused.
- Sandbox device emulation as defense-in-depth.

## References

- [Comsecuris: VMware vGPU shader vulnerabilities (SVGA heap/stack overflows)](https://comsecuris.com/blog/posts/vmware_vgpu_shader_vulnerabilities/)
- [Qualys ThreatPROTECT: VMSA-2024-0010 (CVE-2024-22268 shader bug, requires 3D enabled)](https://threatprotect.qualys.com/2024/05/15/vmware-patches-critical-vulnerabilities-in-workstation-and-fusion-cve-2024-22267-cve-2024-22268-cve-2024-22269-cve-2024-22270/)
