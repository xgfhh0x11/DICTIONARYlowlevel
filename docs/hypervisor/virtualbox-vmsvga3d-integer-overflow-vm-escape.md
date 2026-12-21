# VirtualBox VMSVGA3D integer overflow VM escape (CVE-2025-30712)

> An integer overflow in VirtualBox's VMSVGA 3D surface-size calculation under-allocates a buffer while tracking a larger size, yielding out-of-bounds host read/write and a guest-to-host escape.

## Mechanism

!!! note "Bug class / invariant"
    VirtualBox emulates the **VMSVGA** 3D graphics device in the host VMM. The invariant is that
    the buffer allocated for a surface matches the size the device subsequently uses. CVE-2025-30712
    is an **integer overflow / wraparound** (CWE-190): `vmsvga3dSurfaceMipBufferSize` overflows so
    that a **0-byte allocation** is made while VirtualBox records a *larger* tracked size.

    Later, `vmsvga3dSurfaceMapInit` computes a row stride (`cbRow`) from guest-supplied dimensions
    **without validating against the real allocation size**. Operations that walk the surface then
    read and write outside the under-sized buffer — a linear
    [out-of-bounds write](../primitive/out-of-bounds-write.md) (and OOB read) into host VMM memory.

The conceptual root cause is a **size/allocation mismatch born of an integer overflow**: the
allocator and the consumer disagree about the buffer's true size, and the consumer trusts
guest-controlled dimensions. The public analysis describes escalating this to arbitrary host R/W
and control-flow via function pointers in host graphics state.

## Walkthrough

!!! warning "Conceptual only"
    High-level model from the Google security-research advisory (GHSA-qx2m-rcpc-v43v) and NVD. No
    weaponized exploit, offsets, or gadget chain is reproduced.

1. **Create a 3D surface** (as a privileged guest) with dimensions chosen to overflow the size
   computation, forcing a tiny/zero allocation but a large tracked size.
2. **Map and operate on the surface.** `cbRow` is derived from guest dimensions, unchecked against
   the real allocation.
3. **Read/write out of bounds.** Surface-walking commands access host memory beyond the buffer.
4. **Escalate to escape.** The OOB R/W is steered to overwrite host control structures, reaching
   guest-to-host code execution (CVSS scope changed, C:H/I:H).

## Detection

!!! note "Host / telemetry signals"
    - **VMM crashes** correlated with guest 3D/VMSVGA activity; collect dumps and VBox.log.
    - **Anomalous 3D surface commands:** guests creating surfaces with extreme dimensions.
    - **EDR:** heap-corruption or control-flow anomalies in the VirtualBox VMM.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the Oracle patch.** Fixed in VirtualBox **7.1.8** (Oracle Critical Patch Update,
      April 2025).
    - **Disable 3D acceleration** for VMs that do not need it — this removes the VMSVGA3D surface.
    - **Keep VirtualBox current** via Oracle Critical Patch Updates; only run trusted guests.
    - **Least-privilege the VMM** on the host to contain a successful escape.

## References

- [NVD — CVE-2025-30712](https://nvd.nist.gov/vuln/detail/CVE-2025-30712)
- [Google Security Research — GHSA-qx2m-rcpc-v43v (VirtualBox VM escape via VGA device)](https://github.com/google/security-research/security/advisories/GHSA-qx2m-rcpc-v43v)
