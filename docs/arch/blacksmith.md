# Blacksmith

> A Rowhammer fuzzer that crafts *non-uniform*, frequency-domain hammering patterns (frequency / phase / amplitude) to defeat in-DRAM Target Row Refresh (TRR) — bit flips on all 40 tested DDR4 DIMMs.

## Mechanism

!!! note "Why it works"
    TRR (Target Row Refresh) is the in-DRAM defense that watches for rows being
    hammered and sneaks an extra refresh into aggressor neighbors before they flip.
    Its sampler has **finite capacity and a fixed detection heuristic**: it can only
    track a handful of aggressors, and it assumes attackers hammer rows **uniformly**
    (every aggressor the same number of times, in lockstep), as prior single-/double-/
    n-sided patterns did. TRRespass already showed *many-sided* hammering overwhelms
    the sampler; Blacksmith goes further.

    Blacksmith's invariant: the **order, regularity, and intensity** of accesses — not
    just the raw count — decide whether the sampler is fooled. It models a hammering
    pattern in the **frequency domain** with three knobs:

    - **frequency** — how often each aggressor is accessed within one refresh interval,
    - **phase** — where in the refresh interval the accesses fall,
    - **amplitude** — how many accesses per burst.

    By making aggressors hammer at **different, non-uniform frequencies**, the pattern
    keeps real victim rows under continuous pressure while the TRR sampler — synchronized
    to the uniform assumption — repeatedly refreshes the *wrong* rows. The space of such
    patterns is huge, so Blacksmith **fuzzes** the parameters per DIMM.

This builds directly on classic [Rowhammer](rowhammer.md) and the
[double-sided](double-sided-rowhammer.md) / [many-sided](many-sided-rowhammer.md)
escalation; [TRRespass](trrespass.md) is the immediate predecessor it improves on.

## Walkthrough

The reference implementation is open-source from COMSEC (ETH Zürich).

**1. Build.** It needs a contiguous physical region (1 GB hugepage) so DRAM row/bank
addressing is controllable.

```bash
git clone https://github.com/comsec-group/blacksmith
cd blacksmith && mkdir build && cd build
cmake .. && make -j
```

**2. Fuzz patterns on the installed DIMM.** Blacksmith samples random frequency /
phase / amplitude assignments, hammers them, and scans the contiguous region for
flips, keeping patterns that produce them.

```bash
sudo ./blacksmith --dimm-id 0 --runtime-limit 43200   # 12-hour run
```

??? example "Representative fuzzing output"
    ```text
    [+] mapped 1 GiB hugepage, base PA 0x1c0000000
    [+] reverse-engineered DRAM addressing: 16 banks
    [+] fuzzing non-uniform patterns (freq/phase/amplitude) ...
    [+] pattern #2271  aggressors=18  -> 4 bit flips
    [+] best pattern this run: 138601 total bit flips
    [+] dumping effective pattern + mapping to stdout.json
    ```

**3. Replay the winning pattern** to land a flip in an exploitable target (page
table entry, RSA-2048 modulus, or the `sudo` binary). Reported end-to-end
exploitation ranged from ~seconds to hours depending on vendor.

!!! warning "Footguns"
    - Without a truly **contiguous** region (hugepage / `pagemap`), you can't reliably
      place aggressors and victim in the same bank — you'll hammer noise. See
      [DRAM bank/row addressing reverse engineering](dram-bank-row-addressing-reverse-engineering.md).
    - Patterns are **per-DIMM**: a winning frequency assignment on one module rarely
      transfers, which is exactly why fuzzing (not a fixed pattern) is required.

## Detection

- Performance-counter monitors for pathological row-activation (`ACT`) rates per bank
  can flag hammering; Blacksmith's non-uniformity makes thresholding harder.
- DDR5 on-die ECC and refresh-management (RFM) raise the bar but are not a full fix.

## Mitigation

- Move to memory with proper Rowhammer mitigation (RFM / probabilistic refresh,
  stronger TRR, ECC); increased refresh rate (lower tREFI) reduces but does not
  eliminate flips.

## References

- P. Jattke, V. van der Veen, P. Frigo, S. Gunter, K. Razavi. *BLACKSMITH: Scalable
  Rowhammering in the Frequency Domain.* IEEE S&P 2022 —
  <https://comsec.ethz.ch/wp-content/files/blacksmith_sp22.pdf>
- COMSEC project page — <https://comsec.ethz.ch/research/dram/blacksmith/>
- Source — <https://github.com/comsec-group/blacksmith>
