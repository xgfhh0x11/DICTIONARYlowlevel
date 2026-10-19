# DICTIONARYlowlevel

A source-backed encyclopedia of low-level security techniques.

This site is the **public defensive sample** of the corpus: hardening,
mitigation, and detection techniques across the kernel, hypervisor,
microarchitecture, and firmware layers. Every entry is short, cross-referenced,
and cited.

## How to read an entry

Each card follows the same shape:

- **Mechanism** — what the defense is and *why it works*, at the level of the
  invariant it enforces.
- **Walkthrough** — how to observe or configure it on a real system.
- **Mitigation / Detection** — what it buys you and how to tell it is working.
- **References** — the primary sources behind every claim.

## Scope

The published set is the **defense** half of the corpus. Entries whose subject
is an attack, a mitigation bypass, or an offensive primitive are not part of
this public sample. See the [repository README](https://github.com/xgfhh0x11/DICTIONARYlowlevel)
for the full scope and the data model.

## Browse

Start with the **[Catalog](catalog.md)** — a one-page, auto-generated overview of all 150 entries with their summaries, the cross-reference graph, and the most-referenced entries to read first.

Use the navigation sidebar, or the search box, to move through the
**mitigation** entries — from ASLR, DEP, CFI, CET, PAC, and MTE to the kernel
hardening, speculative-execution mitigations, and platform integrity features.
