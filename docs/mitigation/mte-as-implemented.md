# MTE As Implemented (Project Zero MTE analysis)

> Mark Brand's Project Zero study of how Memory Tagging Extension behaves *as actually deployed*: synchronous MTE is a strong barrier, but asynchronous MTE degrades to a "soft mitigation," and known-tag / unknown-tag reasoning plus software gaps leave exploitation windows.

## Mechanism

!!! note "Where the boundary weakens"
    [MTE](memory-tagging-extension.md) is sound in principle, but its *security
    value depends on the reporting mode and the surrounding software*. Brand's
    analysis separates two regimes:

    - **Sync-MTE** — a tag mismatch faults *precisely* and suppresses the access.
      An attacker who does not already know the correct tag has only a ~1/16 chance
      per attempt and is caught on the first wrong guess. This is the strong case.
    - **Async-MTE** — the mismatched access **completes**; the fault is merely
      *flagged* and delivered later (typically on return to the kernel / next timer
      tick). This converts a hard stop into a *race*: if the exploit finishes its
      work before the deferred check is delivered, the corruption already happened.

    Two attacker mental models follow. **Known-tag**: leak or otherwise learn the
    target granule's tag, then craft a pointer that matches — no fault at all.
    **Unknown-tag**: guess; under sync-MTE a wrong guess is fatal, but under
    async-MTE a thread can keep going, and the deferred-delivery window can be
    *widened* (e.g. by avoiding syscalls in the faulting thread, or by driving the
    corrupting access from a *different* thread whose async failure the attacker
    arranges not to be acted on). Brand also reports **no MTE-specific speculative
    side channel** beyond ordinary Spectre — and notes MTE deliberately must *not*
    block speculative tag reads, or it would itself become a tag-check oracle.

## Walkthrough

Conceptual, from the public write-up — no exploit primitives.

**1. Establish the mode.** Determine whether the target runs sync, async, or
asymmetric MTE. Security depends almost entirely on this.

**2. Defeat the tag, not the architecture.** Either obtain the tag (known-tag, via
a leak/oracle) so accesses match, or operate inside the async deferral window
(unknown-tag) so the eventual fault arrives too late to matter.

**3. Widen / dodge the window.** Brand highlights software gaps that help the
async case, e.g.:

```text
- async failures from one thread may not stop *other* threads mid-exploit
- kernel paths returning EFAULT (not SIGSEGV) on a tag failure can act as oracles
- a first-chance fault handler that returns "handled" suppresses the kill
```

??? example "Why timing matters"
    Brand estimates that with a typical timer tick (e.g. `CONFIG_HZ_250`) an
    async-MTE exploit must complete in roughly **~0.2 ms** to reach high
    reliability — a tight but achievable race, which is precisely why he classifies
    **async-MTE as a "soft mitigation."**

!!! warning "Sync vs async is the whole ballgame"
    The headline defensive takeaway: an attacker who can keep a corrupting thread
    from being interrupted, or coerce work onto threads whose async failures are
    not delivered, can treat async-MTE as a *probabilistic speed bump*. Sync-MTE
    does not offer these escape hatches.

## Detection

- **Async tag faults that *don't* crash.** Telemetry showing `SEGV_MTEAERR`
  events, or processes surviving after async tag failures, indicates exploitable
  deferral windows — investigate even when the process does not die.
- **Custom/first-chance fault handlers** that swallow tag-check faults (returning
  "handled") are a red flag; monitor for code that intercepts `SIGSEGV` on tagged
  processes.
- **EFAULT-returning kernel paths** repeatedly hit on tagged user pointers can be
  tag-probing oracles — watch syscall error patterns.
- **Tag-guessing bursts** against one allocation resemble
  [MTE tag brute-force](mte-tag-brute-force.md).

## Mitigation

- **Deploy synchronous MTE on security boundaries.** Async/asymmetric trade
  precision for performance and, per this analysis, materially weaken the
  guarantee. Prefer sync for the kernel/userspace trust edge.
- **Close the software gaps:** ensure async failures terminate the *whole* process
  (not just signal one thread), avoid handlers that suppress tag faults, and audit
  kernel error paths that leak tag-check outcomes via return codes.
- **Combine defenses.** MTE alone is probabilistic; pair with allocator hardening,
  [PAC](pac.md)-based control-flow integrity, and tag-leak hardening. Enhanced MTE
  ([memory-integrity-enforcement-enhanced-mte](memory-integrity-enforcement-enhanced-mte.md))
  is Apple's response to exactly these "as-implemented" weaknesses.
- **Residual risk:** known-tag bypass via leaks, async deferral races, and the
  inherent ~1/16 collision remain even with perfect configuration.

## References

- [Project Zero — MTE As Implemented, Part 1](https://projectzero.google/2023/08/mte-as-implemented-part-1.html)
- [Linux kernel: Memory Tagging Extension (MTE) in AArch64 Linux](https://docs.kernel.org/arch/arm64/memory-tagging-extension.html)
