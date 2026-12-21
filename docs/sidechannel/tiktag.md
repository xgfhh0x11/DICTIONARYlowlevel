# TikTag (MTE tag leak via speculation)

> Speculatively probe an address's ARM MTE tag and read the guess out of the cache — turning MTE's probabilistic 4-bit tag into a deterministically leakable oracle.

## Mechanism

!!! note "Why it works"
    ARM Memory Tagging Extension (MTE) attaches a 4-bit *tag* to every 16-byte
    granule and to every pointer; a load/store faults if the pointer tag does
    not match the memory tag. With only 16 possible tags, MTE's protection is
    *probabilistic* (a random guess succeeds ~1/16). TikTag (Kim et al., 2024)
    breaks that probability by building a **speculative tag-check oracle**: it
    makes the result of a tag check observable in the cache *before* the
    architectural fault is delivered, so an attacker can confirm a guessed tag
    instead of betting on it.

    Two gadgets realize the oracle:

    - **TikTag-v1** — exploits speculation shrinkage. On a *speculative* tag-check
      fault the core curtails further speculative execution and **data
      prefetching**. So a later access (`TEST`) to a probe address is performed
      (and cached) only if the tag *matched*; on mismatch the probe stays
      uncached.
    - **TikTag-v2** — exploits store-to-load forwarding. A store then load to the
      same address within a few instructions normally forwards; a tag-check
      fault **blocks the forward**, again producing a cache-state difference at
      a probe line keyed on match vs. mismatch.

    In both cases the secret-dependent effect is a cache hit/miss, recovered
    with a Flush+Reload-style measurement. The invariant: *MTE's tag check is a
    speculative branch whose outcome leaves an architecturally-invisible but
    microarchitecturally-observable cache footprint.* Brute-forcing all 16 tags
    then deterministically recovers the real tag — defeating MTE-as-a-mitigation
    for use-after-free / overflow exploits (e.g. in Chrome's V8 and the Linux kernel).

## Walkthrough

The attacker needs a TikTag gadget reachable with attacker-influenced pointers,
plus a cache probe array. TikTag-v2's JS-level shape (from the paper):

```javascript
// guessptr carries a GUESSED tag; probe[] is the cache oracle
victim[idx] = PROBE_OFFSET;   // store through guessptr
val = victim[idx];            // load through guessptr (store->load forward)
return probe[val];            // TEST: caches probe[] only if forward succeeded
```

1. **Set up the oracle.** Flush `probe[]` from cache.
2. **Train** the branch predictor with a *valid* tag so the gadget executes
   speculatively for the guessed tag.
3. **Speculate with a guessed tag.** If guess == real tag the check passes,
   the forward/prefetch happens, and the `TEST` line is cached; if it mismatches
   the cache stays cold.
4. **Reload `probe[]`** and time it — a fast access means *this guess was the
   real tag*.
5. **Sweep** the 16 tags; the hit reveals the tag of the target granule.

```text
$ ./tiktag --gadget v2 --target 0x...  # conceptual
training predictor ... ok
sweeping tags 0x0..0xf:
  tag 0x0  reload 232 cyc  (miss)
  tag 0x1  reload 240 cyc  (miss)
  ...
  tag 0xA  reload  74 cyc  (HIT)   <- leaked MTE tag = 0xA
```

??? example "Reported results"
    ```text
    Chrome / V8 (TikTag-v2): 95/100 runs, ~2.54 s avg to leak a tag
    V8 (TikTag-v1):         100/100 runs, ~3.04 s avg
    Linux kernel UAF (TikTag-v1, snd_timer_user_read gadget):
                             97/100 runs, ~6.86 s avg
    Tag recovery is deterministic once the gadget + cache oracle exist.
    ```

## Detection

Hard to detect at the software level: the leak rides on legitimate speculative
execution. Behavioral signatures are tight Flush+Reload-style loops over a probe
array combined with repeated faulting accesses — the same HPC tells (high
`L2`/`LLC` miss rates) used against cache attacks.

## Mitigation

- Treat MTE as defense-in-depth, not a standalone probabilistic barrier.
- Insert speculation barriers (`isb`/data-dependent barriers) between the tag
  check and any secret-dependent access; avoid TikTag gadget patterns near
  attacker-controlled pointers.
- See ../mitigation/arm-memory-tagging-extension.md and the related
  mte-tag-brute-force entry; related speculative/prediction channels: spectre,
  pacman.

## References

- Juhee Kim, Jinbum Park, Sihyeon Roh, Jaeyoung Chung, Youngjoo Lee, Taesoo Kim,
  Byoungyoung Lee. *TikTag: Breaking ARM's Memory Tagging Extension with
  Speculative Execution.* 2024 — <https://arxiv.org/abs/2406.08719>
- HTML full text — <https://arxiv.org/html/2406.08719v1>
