# DICTIONARYlowlevel

A source-backed encyclopedia of low-level security techniques.

This site is the **full corpus**: attack techniques, exploitation primitives,
and the defenses that stop them, across the kernel, hypervisor,
microarchitecture, firmware, and side-channel layers. Every entry is short,
cross-referenced, and cited.

## How to read an entry

Each card follows the same shape:

- **Mechanism** — what the technique is and *why it works*, at the level of the
  invariant it relies on or enforces.
- **Walkthrough** — how it plays out on a real system, at a conceptual level.
- **Mitigation / Detection** — what stops it, or how to tell it is happening.
- **References** — the primary sources behind every claim.

## Scope

The corpus spans six categories:

- **kernel** — Linux and Windows kernel attack surfaces, LPE techniques, and primitives.
- **hypervisor** — guest-to-host escapes, VMM internals, and introspection.
- **primitive** — memory-corruption and code-reuse building blocks.
- **sidechannel** — transient-execution, cache, and physical side channels.
- **arch** — microarchitecture, firmware/UEFI, and platform-integrity topics.
- **mitigation** — hardening, exploit mitigations, and detection techniques.

Everything here is reference material for defenders, researchers, and students:
the write-ups explain *why* a technique works, not turnkey weaponized tooling.

## Browse

Start with the **[Catalog](catalog.md)** — a one-page, auto-generated overview
of the whole corpus with every entry's summary, the cross-reference graph, and
the most-referenced entries to read first.

Use the navigation sidebar or the search box to move through the categories.
See the [repository README](https://github.com/xgfhh0x11/DICTIONARYlowlevel)
for the data model and contribution guide.
