# Spook.js

> A JavaScript Spectre attack that defeats Chrome's Strict Site Isolation by exploiting cases where pages sharing an **eTLD+1** land in the *same* renderer process, then uses speculative type confusion to read across the address space.

## Mechanism

!!! note
    Strict Site Isolation does not "fix" Spectre; it *contains* it by putting
    different sites in different OS processes, so a Spectre read inside a
    renderer can only see that site's own memory. Spook.js attacks the
    **granularity of that boundary**. Chrome's isolation unit is the **eTLD+1**
    (effective top-level domain plus one label, e.g. `example.com`), *not* the
    full origin. Pages sharing an eTLD+1 — `attacker.example.com` and
    `victim.example.com` — can be **co-located in one renderer process**,
    especially under memory pressure where Chrome consolidates renderers. Once
    co-located, attacker JavaScript and victim data share an address space, and a
    [spectre](spectre.md)-style transient read can reach the victim's bytes. The
    leak primitive is **speculative type confusion**: the attacker transiently
    forces the JS engine to treat an object as the wrong type, defeating the
    engine's value/pointer tagging so two 32-bit values can be fused into a
    64-bit pointer that the speculative path dereferences. The broken invariant:
    site isolation assumes cross-site data never co-resides; eTLD+1 granularity
    plus renderer consolidation violates it.

## Walkthrough

High-level, from the public paper/site; no engine-specific gadget is given.

1. **Achieve co-location.** Lure the victim into opening attacker-controlled
   content under the *same eTLD+1* as the target (a hosted user page, a comment
   widget, etc.), and induce memory pressure so Chrome shares the renderer.

2. **Speculative type confusion.** Transiently mistrain the JS engine so an
   object is accessed as the wrong type, yielding an out-of-bounds /
   mistyped read that the architectural path would reject:

??? example "Conceptual logical steps"
    ```text
    co-locate:   attacker.example.com  +  victim.example.com  -> same renderer
    confuse:     transiently treat obj as wrong type -> forge 64-bit pointer
    read:        speculative load [forged_ptr] -> secret byte
    encode:      secret -> timing of a JS-visible cache/array access
    recover:     amplified Flush+Reload-style timing in JavaScript
    ```

3. **Encode + recover.** The secret steers a cache access whose latency is
   measured from JavaScript (a [flush-reload](flush-reload.md)-style channel
   adapted to the browser), reconstructing the bytes.

!!! warning
    Demonstrated impact includes recovering autofilled credentials, data from
    other same-eTLD+1 pages, and — via the extension architecture — secrets such
    as a password-manager extension's contents. Chromium-based browsers (Chrome,
    Edge, Brave) were affected; Firefox/Safari use different JS engines.

## Detection

There is no reliable server- or host-side detection: the attack runs entirely in
the victim's browser and leaves no architectural trace. Operators can only watch
for the *preconditions* — third-party / user-supplied content hosted under a
sensitive eTLD+1 — as a risk indicator, not a detector.

## Mitigation

- **Separate untrusted content by eTLD+1**: host user-supplied or third-party
  code on a *distinct registrable domain* (and register custom suffixes on the
  Public Suffix List) so it can never share a renderer with sensitive pages.
- **Chrome Strict Extension Isolation** (Chrome 92+) places each extension in its
  own process, closing the extension-leak path.
- Keep the browser updated; rely on the browser's evolving site-isolation and
  Spectre hardening (process-per-site improvements, JS-timer coarsening,
  `COOP`/`COEP` cross-origin isolation for sensitive apps).
- Underlying CPU defenses ([retpoline](../mitigation/retpoline.md) / eIBRS) do
  not remove the in-process JS read; isolation granularity is the real fix.

## References

- [Spook.js: Attacking Chrome Strict Site Isolation via Speculative Execution (project site)](https://www.spookjs.com/)
- [Spook.js paper (PDF)](https://www.spookjs.com/files/spook-js.pdf)
- [Spook.js — IEEE S&P 2022 (IEEE Xplore)](https://ieeexplore.ieee.org/document/9833711/)
