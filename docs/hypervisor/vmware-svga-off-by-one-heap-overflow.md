# VMware SVGA off-by-one heap overflow (CVE-2020-3969)

> An off-by-one heap overflow in the SVGA device can let a 3D-enabled guest execute code on the host.

## Mechanism

!!! note "The invariant that is crossed"
    The SVGA emulation computes the size of host heap buffers from guest input.
    The boundary protected is **guest → host code execution**. CVE-2020-3969 is
    an *off-by-one* heap overflow: a length/loop-bound computation is wrong by a
    single element, so the emulator writes one unit past the end of a host heap
    allocation. That single out-of-bounds byte/word corrupts the adjacent heap
    object or metadata; with careful heap layout it overwrites a length field,
    pointer, or chunk header that can be promoted into a stronger primitive. The
    violated invariant is spatial memory safety — a classic boundary off-by-one.

Rated Important (CVSS 8.1); "additional conditions beyond the attacker's control"
are needed. Reported by Corentin Bayet and Bruno Pujos (Synacktiv) via ZDI;
fixed in VMSA-2020-0015.

## Walkthrough

High-level, from VMSA-2020-0015:

1. With 3D graphics enabled, the guest issues SVGA operations that hit the
   miscomputed size path.
2. The emulator writes one element past the host heap buffer.
3. With heap grooming, the single-unit overwrite lands on a sensitive adjacent
   field and is escalated toward host code execution.

Off-by-one specifics are in `../primitive/off-by-one-error.md`; exact path omitted.

## Detection

- `vmware.log` / host crash dumps for `vmware-vmx` aborts tied to SVGA activity.
- Heap-corruption detection (guard pages, allocator integrity checks) firing on
  single-element overruns.
- EDR flagging anomalous VMX-process behavior or grooming-like SVGA allocation
  churn.

## Mitigation

- Apply VMSA-2020-0015 (ESXi 6.5/6.7/7.0, Workstation 15.5.5, Fusion 11.5.5).
- Workaround: disable 3D acceleration for the VM.
- Keep host allocator hardening and exploit mitigations enabled.

## References

- [VMSA-2020-0015 (VMware advisory)](https://www.vmware.com/security/advisories/VMSA-2020-0015.1.html)
- [Tenable: VMSA-2020-0015 (Nessus plugin 137826)](https://www.tenable.com/plugins/nessus/137826)
