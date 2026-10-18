# CHERI capabilities

> Unforgeable 128-bit hardware capabilities (bounds + permissions + tag) that enforce spatial and heap-temporal memory safety in the ISA.

## Mechanism

!!! note
    A CHERI capability is a 128-bit in-memory value plus a 1-bit **validity tag**
    held out-of-band (a 129-bit architectural value). The 128 bits encode
    base/bounds, permissions (load, store, instruction-fetch, capability
    load/store), and an object type (otype), using a compressed bounds encoding.
    Capabilities are **unforgeable**: only dedicated capability instructions can
    produce a tag-valid capability, and *any* ordinary write to the memory holding
    a capability automatically **clears the tag to 0**, invalidating it. They are
    **monotonic** — software can narrow bounds or drop permissions to derive a
    more-restricted pointer, but can never widen bounds or add permissions
    (guarded manipulation / provenance).

In CHERI C/C++, ordinary pointers compile to capabilities, so every dereference
is hardware-bounds-checked, giving **spatial safety** (out-of-bounds access
traps) and, with OS support, **heap temporal safety** (freed allocations are
revoked, so dangling pointers fault). Because return/code pointers are
themselves bounded capabilities, buffer-overflow-driven ROP/JOP is structurally
frustrated.

## Walkthrough

Capability format and key instructions (CHERI ISA naming):

- `CSetBounds` — narrow a capability's bounds (used on every `malloc` return and
  sub-object).
- `CAndPerm` — drop permissions.
- capability load/store and capability-relative branches; an out-of-bounds or
  untagged dereference raises a **capability fault**.
- Special capabilities: **PCC** (program-counter capability, bounds executable
  code) and **DDC** (default data capability, mediates legacy integer-pointer
  accesses in hybrid mode).

Modes:

- **pure-capability** — all pointers are capabilities.
- **hybrid** — annotated pointers are capabilities alongside legacy integer
  pointers (gated by DDC).

??? example "Buffer overflow behaviour"
    Writing past the end of a `malloc`'d buffer — whose returned capability has
    its bounds set to the allocation via `CSetBounds` — triggers a hardware
    bounds-check failure (capability exception) at the offending store, instead
    of silently corrupting adjacent memory or a return address.

Hardware/software: Arm's **Morello** board realizes CHERI on an ARMv8-A core
(Neoverse-N1 class, available Jan 2022) under the UK Digital Security by Design
programme. **CheriBSD** ships a spatially memory-safe kernel and userspace, with
heap temporal safety enabled by default since v23.11.

## Mitigation

Residual gaps (the "bypass" surface): **stack temporal safety is not
implemented** and **kernel temporal safety is absent** on CheriBSD/Morello;
temporal safety is heap-only and revocation-dependent. Sub-object overflows
require explicit opt-in sub-object bounds. CHERI does not stop logic bugs,
data-only attacks, or type confusion within bounds. Compare hardware tagging in
[ARM Memory Tagging Extension](arm-memory-tagging-extension.md).

## References

- [CHERI: The Arm Morello Board — University of Cambridge (CTSRD)](https://www.cl.cam.ac.uk/research/security/ctsrd/cheri/cheri-morello.html)
- [CHERI OS-feature matrix — Morello Project](https://www.morello-project.org/cheri-feature-matrix/)
