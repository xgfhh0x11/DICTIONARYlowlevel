# Hyper-V NT Kernel Integration VSP heap overflow EoP, exploited (CVE-2025-21333)

> A heap-based buffer overflow in the Hyper-V NT Kernel Integration VSP driver (`vkrnlintvsp.sys`) that an unprivileged local user can drive to SYSTEM; exploited in the wild and patched January 2025.

## Mechanism

!!! note "Bug class / invariant"
    `vkrnlintvsp.sys` is the **NT Kernel Integration VSP**, a Virtualization Service Provider
    that backs lightweight, container-style VMs such as Windows Sandbox and Defender
    Application Guard. Public analysis (Quarkslab/pwnfuzz and the IBM X-Force tracking) places
    the defect in the security-descriptor handling routine
    `VkiRootAdjustSecurityDescriptorForVmwp()`. The invariant is the universal one for kernel
    copies: **the destination allocation must be sized for the data being copied, and any size
    derived from user input must be validated.**

    The bug is a classic **heap-based buffer overflow** (CWE-122). When the routine processes a
    user-supplied `SECURITY_DESCRIPTOR`, it copies the DACL with a length taken from the
    attacker-controlled `Dacl->AclSize` field — conceptually `memmove(dst, Dacl, Dacl->AclSize)`
    — **without checking that size against the destination**. An inflated `AclSize` overruns a
    **Paged Pool** allocation. The vulnerable routine is reachable from a low-privilege caller
    via the (undocumented) cross-VM event syscall surface (`NtCreateCrossVmEvent` /
    `NtCreateCrossVmMutant`), which carries an `OBJECT_ATTRIBUTES` containing the malicious
    security descriptor. This makes it a **local elevation of privilege**, not a guest escape.

This is the same root-cause family as a classic
[out-of-bounds write](../primitive/out-of-bounds-write.md):
a controlled-length overflow into the pool, shaped into a read/write primitive.

## Walkthrough

!!! warning "Conceptual only"
    The steps below summarize the *public* writeups (pwnfuzz/Quarkslab breakdown, and the
    MrAle98 PoC description) at a logical level. No offsets, gadget chains, or copy-paste
    exploit are reproduced; pool-grooming specifics and the working primitive are omitted.

1. **Prerequisite.** The Windows Sandbox / NT Kernel Integration VSP feature must be present so
   the cross-VM event syscalls and `vkrnlintvsp.sys` are reachable from user mode.
2. **Trigger the overflow.** The attacker calls the cross-VM event creation path with an
   `OBJECT_ATTRIBUTES` whose security descriptor carries a DACL with an oversized `AclSize`,
   causing the unchecked copy to overflow a Paged Pool allocation (public PoC notes an overflow
   on the order of tens of KB, only partially controllable).
3. **Groom adjacent objects.** The overflow is aimed at **WNF (Windows Notification Facility)
   state-data** objects placed in the paged pool, corrupting an adjacent victim object.
4. **Pivot to an I/O ring.** Corrupted WNF entries are freed and reallocated so the attacker
   controls **one entry** of an I/O ring's registered-buffer array
   (`_IOP_MC_BUFFER_ENTRY`, pool tag `IrRB`), pointing it at attacker user-space memory.
5. **Arbitrary read/write.** Submitting I/O ring read/write operations then dereferences the
   attacker-controlled buffer entry, yielding controlled kernel read/write — which is escalated
   to SYSTEM.

??? example "The unchecked copy (illustrative pseudo-logic)"
    ```text
    # vkrnlintvsp.sys security-descriptor handling (conceptual)
    dst = ExAllocatePool(PagedPool, expected_size)
    # MISSING: validate Dacl->AclSize <= expected_size
    memmove(dst, Dacl, Dacl->AclSize)   # attacker-inflated AclSize -> pool overflow
    ```

## Detection

!!! note "Host / telemetry signals"
    - **Sandbox-driver usage by odd callers:** processes that are not Windows Sandbox / WDAG
      opening the cross-VM event surface or loading paths touching `vkrnlintvsp.sys`.
    - **Paged-pool corruption bugchecks:** `BAD_POOL_HEADER` / pool-corruption crashes; in
      lab/repro enable Driver Verifier + Special Pool on `vkrnlintvsp.sys`.
    - **I/O ring abuse heuristics:** unusual `NtSubmitIoRing` / I/O ring registered-buffer
      activity following pool grooming; EDR telemetry on `IoRing` object manipulation.
    - **WNF anomalies:** mass free/realloc of WNF state-data objects is a known grooming
      signal for this and similar pool exploits.
    - **Known-exploited status:** Microsoft marked CVE-2025-21333 as exploited in the wild at
      release — prioritize hunting on unpatched hosts.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the January 2025 patches.** Microsoft fixed CVE-2025-21333 in the January 2025
      Patch Tuesday; because it was exploited in the wild, patching is urgent.
    - **Reduce the feature surface:** if Windows Sandbox / Defender Application Guard /
      container features are not needed, disabling them removes reachability of the vulnerable
      syscalls and driver.
    - **Keep kernel exploit-mitigations on:** HVCI/VBS, kernel CFG, and pool integrity
      protections raise the cost of converting the overflow into reliable read/write.
    - **Least privilege + EDR:** restrict local code execution on sensitive hosts and rely on
      EDR coverage of the I/O ring / WNF grooming patterns above.

## References

- [NVD — CVE-2025-21333](https://nvd.nist.gov/vuln/detail/CVE-2025-21333)
- [pwnfuzz Labs — CVE-2025-21333 breakdown (vkrnlintvsp.sys)](https://labs.pwnfuzz.com/breakdowns/cve-2025-21333/)
- [MrAle98 — CVE-2025-21333 PoC (WNF + I/O ring write-up)](https://github.com/MrAle98/CVE-2025-21333-POC)
- [The Register — Microsoft fixes exploited Hyper-V privilege escalation flaws (Jan 2025)](https://www.theregister.com/2025/01/15/patch_tuesday_january_2025/)
