# TLBleed

> Spy on a victim's memory accesses through shared TLB set residency on an SMT sibling — leaking secrets even when the data cache is fully isolated by CAT/TSX.

## Mechanism

!!! note "Why it works"
    Cache side-channel defenses (Intel CAT cache partitioning, TSX-based cache
    pinning) assume the *cache* is the only shared microarchitectural channel.
    TLBleed (Gras, Razavi, Bos, Giuffrida — USENIX Security 2018) shows the
    **Translation Lookaside Buffer** is a second, independent channel that those
    defenses don't cover. The TLB caches virtual→physical translations; it is
    set-associative and, on SMT (hyperthreaded) cores, the **dTLB is shared by
    both logical threads**. When the victim touches a page, it installs a
    translation into a specific TLB set; an attacker thread on the sibling core
    that has filled that set will see one of its own entries **evicted**, which
    it detects by timing — a Prime+Probe in TLB space.

    Two pieces make it work:

    1. **Reverse-engineered TLB addressing.** The function mapping a virtual
       address to a TLB set was undocumented; the authors reverse-engineered it
       for recent Intel cores, so the attacker knows which set a given page maps
       to.
    2. **Temporal analysis, not spatial.** A TLB set is coarse (covers many
       pages), so simple presence/absence is weak. Instead a machine-learning
       classifier reads the *temporal pattern* of set activity over time to
       reconstruct the victim's secret-dependent access sequence.

    The invariant exploited: *address translation leaves a shared, observable
    footprint in the TLB that is independent of — and unprotected by — cache
    isolation.*

## Walkthrough

The attack co-locates an attacker thread on the same physical core as the victim
(SMT sibling) and Prime+Probes a targeted TLB set.

1. **Co-locate.** Pin attacker and victim to the two logical CPUs of one
   physical core so they share the dTLB/sTLB.
2. **Prime.** Walk a set of pages that map to the target TLB set, filling it.
3. **Wait** while the victim runs the secret-dependent code (e.g. a scalar
   multiplication that branches on key bits).
4. **Probe.** Re-access the priming pages and time the walk; slow pages were
   evicted → the victim used that TLB set in this window.
5. **Classify.** Feed the per-window timing series to a trained classifier to
   recover the bit sequence.

```c
// Conceptual TLB Prime+Probe of one set (pages chosen to collide in that set)
for (int i = 0; i < WAYS; i++) (void)*(volatile char *)prime_pages[i];   // prime
victim_runs();                                                            // wait
for (int i = 0; i < WAYS; i++) {
    uint64_t t0 = rdtscp();
    (void)*(volatile char *)prime_pages[i];     // re-touch -> times the TLB walk
    samples[i] = rdtscp() - t0;                 // slow == evicted by victim
}
```

??? example "Reported results"
    ```text
    Target: libgcrypt EdDSA (Curve25519), state-of-the-art cache isolation on
    Leak: 256-bit EdDSA secret key
    From a SINGLE capture + ~17 s of analysis -> 98% success
    RSA (hardened against Flush+Reload): 92% of key bits reconstructed
    Works through Intel CAT and TSX cache protections.
    ```

## Detection

- TLB-pressure Prime+Probe shows up as anomalous TLB miss rates; `perf` counters
  like `dTLB-load-misses` / `iTLB-load-misses` spike on a colluding sibling.
- SMT co-location is required, so detecting/avoiding cross-tenant hyperthread
  sharing is itself a tell.

## Mitigation

- **Disable SMT / hyperthreading** across trust boundaries, or schedule only
  mutually-trusting threads on sibling logical CPUs (single-tenant cores).
- **Constant-time, data-oblivious code** so the page-access (and thus TLB-set)
  pattern is secret-independent — see ../mitigation/constant-time-programming.md.
- Recognize that cache-only defenses (CAT, TSX pinning) do **not** cover the TLB.
- Related cache/DRAM channels: prime-probe, flush-reload, drama.

## References

- Ben Gras, Kaveh Razavi, Herbert Bos, Cristiano Giuffrida. *Translation
  Leak-aside Buffer: Defeating Cache Side-channel Protections with TLB Attacks.*
  USENIX Security 2018 —
  <https://www.usenix.org/conference/usenixsecurity18/presentation/gras>
- VU Amsterdam research record —
  <https://research.vu.nl/en/publications/translation-leak-aside-buffer-defeating-cache-side-channel-protec/>
