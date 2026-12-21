# CTPP eviction set search

> CTPP ("Conflict Testing with Probe+Prune") is a fast and stealth eviction-set search algorithm for Intel LLCs that hybridizes Conflict Testing with Prime+Prune+Probe to be both accurate and detector-evading.

## Mechanism

!!! note "Theory / invariant"
    An **eviction set** is a group of addresses all congruent with a target
    (mapping to the same cache set). For a W-way cache you need at least W
    congruent addresses; a **minimal** set has exactly W and is preferred because
    it primes fastest and generates the least noise. On Intel the LLC is sliced by
    an undisclosed hash, so eviction sets must be found by blind search — see
    [cache eviction-set construction](cache-eviction-set-construction.md).

    CTPP attacks the *stealth* problem against **dynamic cache randomization**:
    a defense that randomizes the address->set mapping and remaps periodically,
    plus a **detector** that watches the per-set eviction distribution and triggers
    an extra remap when a search algorithm leaves an uneven eviction footprint.
    All prior fast searches fail against that detector. CTPP is designed to be
    fast *and* slip under it. It is a hybrid of its two parents:

    - **CT (Conflict Testing):** high success rate but ~10x slower — to evict the
      target it touches ~W-1 extra congruent addresses per address collected.
    - **PPP (Prime+Prune+Probe):** lowest latency (exploits RRIP) but low success
      — if the prime set has more than W congruent addresses, the prune step
      tends to over-remove and leave fewer than W.

    CTPP's two insights: **(1)** use CT only to build a *perfect* W-sized prime
    set (fixing PPP's root failure cause), then refine with probe+prune; and
    **(2)** **swap the order to Probe+Prune** (not the usual Prune+Probe) so the
    eviction footprint the detector keys on is smoothed away.

## Walkthrough

??? example "CTPP algorithm (conceptual, from Algorithm 1)"
    ```
    # Inputs: target x, ways W. Output: eviction set E.

    # --- Phase 1: CT — build a perfect, W-sized prime set C ---
    prime(LLC); access(x)
    while probe(x) is still a HIT:
        a = random_address(); access(a); C.add(a)
    # C now holds exactly enough congruent addresses to evict x.

    # --- Phase 2/3: iterate Probe then Prune until |C| == W ---
    while |C| > W:
        flush(C); access(C)
        R = {}                      # PROBE
        access(x)
        for c in C:
            if probe(c) is a MISS:  # c was evicted -> congruent
                R.add(c)
        E = {}                      # PRUNE
        for c in R:
            if probe(c) confirms congruence:
                E.add(c)
        C = E                       # extra rounds absorb noise
    return E
    ```

Results (paper, 6 Intel CPUs, 2000 trials each):

- **Fastest *and* highest success rate simultaneously.** Sub-millisecond to a few
  ms — e.g. i7-6700: 0.29 ms / 100% with huge pages; **< 5 ms on all tested
  Intel processors**.
- GE (the group-elimination baseline) is far slower; CT/CT-fast are accurate but
  ~10x slower; PPP is fast but lower success.
- **Anti-detection:** against the reimplemented detector, CTPP keeps working
  (~60% evasion) while all other algorithms fail.

!!! warning "Footguns"
    - The exact name is **"Conflict Testing with Probe+Prune,"** a slight
      paraphrase of "Conflict-Testing Prime+Probe." The order is **Probe+Prune**,
      deliberately reversed from PPP — that reversal is what evades the detector.
    - The **GE baseline** is Vila, Köpf, Morales, "Theory and Practice of Finding
      Eviction Sets" (S&P 2019); **CT-fast** comes from Prime+Scope (Purnal et
      al., CCS 2021). CTPP positions itself against both.
    - Evaluated on non-skewed (set-associative / randomized) caches; **randomized
      *skewed* caches are out of scope** and left as future work.

## Detection

The detector CTPP targets computes a per-set eviction z-score, smooths it with a
weighted moving average, and triggers a remap above threshold 5.0 — catching GE's
recursive pruning and PPP's probe step. CTPP partly defeats it via the
probe/prune reorder, so a hardened detector would need to model CTPP's smoother
footprint.

## Mitigation

Dynamic cache randomization with **periodic + triggered remapping**, **skewed
randomized caches** (ScatterCache, Scatter-and-Split — which CTPP does not yet
handle), and fully-associative-style designs (MIRAGE). CTPP demonstrates that
randomization + remapping + detection alone is insufficient against a co-designed
fast-and-stealth searcher. See also
[set-associative cache eviction](set-associative-cache-eviction.md).

## References

- [CTPP: A Fast and Stealth Algorithm for Searching Eviction Sets on Intel Processors (RAID 2023 PDF)](https://wsong83.github.io/publication/comparch/raid2023.pdf)
- [CTPP source code (GitHub)](https://github.com/comparch-security/ctpp)
- [ACM DL: CTPP (DOI 10.1145/3607199.3607202)](https://dl.acm.org/doi/10.1145/3607199.3607202)
