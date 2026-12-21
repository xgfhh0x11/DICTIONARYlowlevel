# MeltdownPrime / SpectrePrime
> Prime+Probe variants of Meltdown and Spectre that exploit invalidation-based cache-coherence protocols, recovering transiently-leaked data without any explicit cache flush.

## Mechanism

!!! note "The invariant that is broken"
    The original Meltdown and Spectre attacks recover the transiently-touched secret using [Flush+Reload](flush-reload.md), which depends on a shared/flushable cache line. MeltdownPrime and SpectrePrime show the *transmit* side of the covert channel can instead use [Prime+Probe](prime-probe.md): the attacker primes a cache set, and when the victim's transient access (on another core) writes to or fetches a line, the **invalidation-based coherence protocol** evicts the attacker's primed line. The boundary crossed is the same transient-execution data leak as Meltdown/Spectre — what is new is that cross-core cache-line *invalidation* (a normal consequence of coherence) is enough to carry the signal, so defenses that assume a flush instruction or shared memory line is required are incomplete. These are the first proposed Prime+Probe variants of Meltdown and Spectre.

## Walkthrough

High-level, drawn from Trippel, Lustig & Martonosi (arXiv:1802.03802):

1. **Automated synthesis.** The authors built a tool that synthesizes microarchitecture-specific programs producing a desired hardware execution pattern, and used it to derive the Prime variants automatically.
2. **Prime.** The attacker fills (primes) a target cache set with its own lines on one core.
3. **Transient victim access.** On a second core, the Meltdown/Spectre transient sequence accesses a secret-dependent address. Under an invalidation-based coherence protocol, that access invalidates the attacker's corresponding primed line.

    ??? example "Conceptual channel shape (fragment only)"
        ```text
        core A: prime cache set S
        core B: transient access to addr depending on secret  -> invalidates a line in S
        core A: probe set S -> the slow (evicted) line reveals the secret bits
        ```
        Only the logical shape is shown; no working PoC is reproduced.

4. **Probe.** The attacker re-times its primed set; the evicted (slow) line indicates which address the victim touched, recovering the secret.
5. **Two-core attack.** Both variants are 2-core attacks leveraging coherence invalidation. As a proof of concept the authors implemented SpectrePrime as a C program on Intel x86, reporting accuracy comparable to Spectre across 100 runs (about 97.9% for Spectre vs 99.95% for SpectrePrime).

## Detection

- **Prime+Probe signatures.** Watch for repeated full-set priming followed by timed re-access of the same cache set — the classic Prime+Probe loop — especially paired across sibling cores.
- **Cross-core contention.** Anomalous coherence/invalidation traffic between two cooperating threads with no legitimate shared data can indicate the channel.
- **Performance counters.** Cache-conflict-miss and coherence-invalidation counters spiking in lockstep with a victim thread's activity are a useful telemetry signal.

## Mitigation

- **Inherit Meltdown/Spectre fixes.** Because the leak source is identical, the transient-execution mitigations apply: KPTI for the Meltdown side and Spectre mitigations (retpoline, speculation barriers, predictor hardening) for the Spectre side. See [Meltdown-US](meltdown-us.md) and [Spectre](spectre.md).
- **Close the transient window, not just the flush channel.** Since Prime+Probe needs no flush instruction, mitigations that merely restrict `clflush` or shared memory are insufficient; defenses must stop the transient secret-dependent access itself.
- **Cache partitioning / isolation.** Partitioning or coloring caches and avoiding co-scheduling untrusted threads on coherence-sharing cores raises the bar for the Prime+Probe transmit channel.

## References

- [MeltdownPrime and SpectrePrime (arXiv:1802.03802)](https://arxiv.org/abs/1802.03802)
- [MeltdownPrime and SpectrePrime (Semantic Scholar)](https://www.semanticscholar.org/paper/MeltdownPrime-and-SpectrePrime:-Attacks-Exploiting-Trippel-Lustig/f8d021c1c501e8d8a950c9d67aa52071a18bc1ea)
