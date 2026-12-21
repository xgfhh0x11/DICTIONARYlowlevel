# Hyper-V vkrnlintvsp.sys heap overflow + I/O ring (CVE-2025-21333)

> A paged-pool heap overflow in vkrnlintvsp.sys (`VkiRootAdjustSecurityDescriptorForVmwp`, where `memmove` trusts a user-controlled `Dacl->AclSize`) is groomed with WNF state data and turned into kernel R/W by corrupting one entry of an adjacent I/O ring's `RegBuffers` array.

## Mechanism

`vkrnlintvsp.sys` is the Hyper-V "NT Kernel Integration VSP." In `VkiRootAdjustSecurityDescriptorForVmwp`, the driver copies a security descriptor's DACL into a paged-pool allocation, but the `memmove` length comes from the attacker-supplied `Dacl->AclSize` field which is **never validated against the allocation size**.

!!! note
    The broken invariant is "the DACL declares its own size, and the driver trusts it." The destination buffer is sized for the legitimate descriptor, but the copy length is whatever `AclSize` the caller put in the user-controlled `SecurityDescriptor` (passed via `OBJECT_ATTRIBUTES`, reached through the cross-VM event creation path / `NtCreateCrossVmEvent`). A larger `AclSize` overflows the paged-pool chunk into adjacent allocations. Because the bug is a *bounded copy of attacker bytes*, it is a precise, content-controlled overflow — ideal for overwriting a chosen pointer in a neighbouring object rather than just smashing structure. The exploit converts it to kernel R/W by making the neighbour an I/O-ring `RegBuffers` pointer array (see [single-entry overwrite](i-o-ring-single-entry-overwrite-r-w-primitive.md)).

The overflow happens in the paged-pool LFH; the demonstrated PoC works in the `0x50` size bucket and can reach ~`0xFFF0` bytes (limited by the subsegment size — going past it crashes).

## Walkthrough

The MrAle98 PoC (Win11 23H2) sequence:

1. **Groom the paged pool with WNF state data.** Allocate many Windows Notification Facility state-data objects (`NtCreateWnfStateName` / `NtUpdateWnfStateData`) so the target LFH bucket is densely and predictably laid out.
2. **Open holes.** Free **two** specific WNF state-data objects positioned right after the soon-to-overflow allocation.
3. **Reclaim with target objects.** Reallocate into the two holes:
   - an I/O-ring `RegBuffers` array (pool tag `IrRB`, an array of pointers to `IOP_MC_BUFFER_ENTRY`), and
   - a `PipeAttribute` object.
4. **Overflow.** Trigger `VkiRootAdjustSecurityDescriptorForVmwp` with an oversized `Dacl->AclSize` so the copy runs off the source chunk and overwrites **one pointer** inside the adjacent `RegBuffers` array, redirecting it to a usermode `IOP_MC_BUFFER_ENTRY` (`Address` = kernel target, `Type=0xC02`, `Size=0x80`). `RegBuffersCount` is user-controllable via `BuildIoRingRegisterBuffers` (only constraint: the final size must be less than `0xFFFFFFFF`).
5. **Kernel R/W.** Submit I/O against the hijacked buffer index: `BuildIoRingWriteFile` -> arbitrary kernel write; `BuildIoRingReadFile` -> arbitrary kernel read; both driven by `NtSubmitIoRing` over a named pipe. The `PipeAttribute` neighbour assists leaking/staging.
6. **SYSTEM.** Use the R/W to locate the SYSTEM `_EPROCESS` token and overwrite the current process's `_EPROCESS.Token`, then spawn a SYSTEM shell.

!!! warning
    The overflow size is bounded by the LFH subsegment; exceeding it corrupts unrelated chunks and bugchecks. Reliability depends on the WNF spray landing the two freed slots immediately after the overflow source, which is why precise grooming (not just bulk spray) is required. Requires the user to be able to reach the Hyper-V cross-VM creation path (default-on where Hyper-V/VBS is enabled).

## Detection

CVE-2025-21333 was patched January 14, 2025 (KB5050021 for 22H2/23H2) and was reported as exploited in the wild. Observables: a low-privileged process issuing cross-VM event creation with an oversized DACL, dense WNF state-name churn (`NtCreateWnfStateName`/`NtUpdateWnfStateData`) followed by I/O-ring buffer registration and submissions whose resolved buffer addresses are kernel-space. EDR can correlate the WNF-spray + I/O-ring + token-swap chain.

## Mitigation

Apply the January 2025 cumulative update, which adds the size validation in `VkiRootAdjustSecurityDescriptorForVmwp`. Disabling Hyper-V / Virtualization-Based Security removes the attack surface where feasible. HVCI does not stop this data-only chain, so patching is the primary control.

## References

- [CVE-2025-21333 PoC — WNF state data + I/O ring IOP_MC_BUFFER_ENTRY (MrAle98)](https://github.com/MrAle98/CVE-2025-21333-POC)
- [CVE-2025-21333 breakdown (pwnfuzz labs)](https://labs.pwnfuzz.com/breakdowns/cve-2025-21333/)
- [CVE-2025-21333 Windows heap-based buffer overflow analysis (Alessandro Iandoli)](https://medium.com/@ale18109800/cve-2025-21333-windows-heap-based-buffer-overflow-analysis-d1b597ae4bae)