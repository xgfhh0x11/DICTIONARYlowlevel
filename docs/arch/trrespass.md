# TRRespass

> Overwhelm in-DRAM Target Row Refresh by hammering many aggressor rows at once, so un-tracked aggressors still flip bits on "Rowhammer-proof" DDR4.

## Mechanism

!!! note
    Target Row Refresh (TRR) is not one mechanism but "a series of different solutions
    coalesced under an umbrella term," and on modern DDR4 it operates entirely **inside
    the DRAM chip**. It works via a **sampler** (tracks the most-activated rows, the
    candidate aggressors) and an **inhibitor** (issues an extra refresh of the
    neighboring victim rows once a threshold is crossed). TRRespass exploits the fact
    that the sampler can only track a **bounded number of aggressor rows** (one module
    tracks only 4). By hammering **many** aggressor rows spread across a bank —
    *Many-sided RowHammer* — the attacker overwhelms the sampler so not every real
    aggressor is tracked/refreshed, and the un-inhibited aggressors still disturb
    victims enough to flip bits.

TRRespass itself is a **scalable black-box RowHammer fuzzer** that searches randomized
many-sided patterns to find ones that defeat a given module's TRR.

## Walkthrough

From Frigo et al., IEEE S&P 2020 (VUSec; github.com/vusec/trrespass).

1. **Reverse-engineer the DRAM address mapping** so the fuzzer knows which physical
   addresses share a bank (the `drama` tool).
2. **Fuzz** randomized many-sided patterns, varying the number and placement of
   aggressor rows (the `hammersuite` fuzzer).
3. **Hammer** each pattern and record flips into "Fliptables."
4. **Analyze** results to find TRR-bypassing patterns.

??? example "Repo usage (from the README)"
    ```
    ./drama        # reverse-engineer the DRAM memory mappings
    sudo ./obj/tester -r 1000000 -v -V ff -T 00 --no-overwrite -o DIMM00   # double-sided test
    sudo ./obj/tester -v --fuzzing                                          # many-sided fuzzing
    ```
    Flags: `-r` accesses per target row, `-V`/`-T` victim/target data patterns,
    `-o` output prefix. Results export as Fliptables, analyzed via `py/hammerstats.py`.

??? example "Reported numbers (from the paper)"
    - RowHammer still works with **as many as 19** aggressor rows.
    - **13 of 42** DDR4 modules (all three major vendors) vulnerable to TRR-aware
      patterns. (The project webpage states "12 of 42"; the paper text says 13.)
    - **5 of 13** tested LPDDR4(X) mobile phones susceptible.
    - With the in-DRAM mitigation off, flips appear at as few as **45K** activations
      (vs. ~139K on DDR3) — DDR4/LPDDR4(X) cells are weaker.

## Detection

In-DRAM TRR is invisible to software and provides no signal; the attack runs as an
ordinary unprivileged process. Memory-access-rate / performance-counter detectors are
the practical (and imperfect) observation point.

## Mitigation

TRRespass demonstrates that **in-DRAM TRR is bypassable** by many-sided hammering, and
the paper notes ECC and doubling/quadrupling the refresh rate are ineffective or
high-overhead against Rowhammer generally. The implied direction is properly-sized TRR
samplers, vendor transparency, and capacity-isolation defenses such as ZebRAM.

## References

- [TRRespass: Exploiting the Many Sides of Target Row Refresh (IEEE S&P 2020, PDF)](https://download.vusec.net/papers/trrespass_sp20.pdf)
- [TRRespass project page (VUSec)](https://www.vusec.net/projects/trrespass/)
- [TRRespass repository (GitHub)](https://github.com/vusec/trrespass)
