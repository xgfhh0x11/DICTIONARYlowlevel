# Many-sided Rowhammer

> Hammer many aggressor rows (often 4–20+) in one bank to overflow the in-DRAM Target Row Refresh (TRR) sampler, so some aggressors escape mitigation and still flip their victims — the technique that re-broke TRR-protected DDR4.

## Mechanism

!!! note "Overwhelm the tracker, not just the cells"
    DDR4 chips ship with **Target Row Refresh (TRR)**: the DRAM (or memory
    controller) samples row activations, and when a row looks over-activated it
    proactively refreshes that row's likely victims. TRR can only track a
    **bounded number** of aggressor rows at once. Classic Rowhammer uses one or
    two aggressors — easily caught.

    Many-sided (n-sided) hammering instead spreads activations across **many**
    aggressor rows in the same bank. With enough distinct aggressors, the sampler
    is overwhelmed: it cannot keep counters for all of them, so at least some
    aggressors go untracked and their refreshes are not issued — letting those
    rows accumulate enough disturbance to flip bits in their victims. TRRespass
    showed up to ~20 aggressors suffices on real DDR4 from all three major
    vendors.

It is the TRR-bypassing generalisation of [double-sided](double-sided-rowhammer.md)
hammering and the basis of [TRRespass](trrespass.md); later
[Blacksmith](blacksmith.md) makes the patterns non-uniform/frequency-based.

## Walkthrough

**1. Recover the bank/row mapping.** You must place many aggressors in the *same
bank* at controlled row distances; recover the mapping first (see
[DRAM bank/row addressing reverse-engineering](dram-bank-row-addressing-reverse-engineering.md)).

**2. Construct an n-sided pattern.** Pick N aggressor rows in the bank and hammer
them round-robin so total activations stay high while no single row dominates.

```text
aggressors = {R0, R1, ..., R_{N-1}}  // same bank, N up to ~20
loop:
    for r in aggressors:
        access(r); flush(r)   // activate each aggressor in turn
```

**3. Sweep N and offsets; template.** Vary the number of sides and row spacing,
hammering and scanning for flips, because the optimal N depends on the chip's TRR
sampler size.

??? example "TRRespass result (S&P 2020)"
    ```text
    up to ~20 aggressor rows bypass TRR
    flips on DDR4 from Samsung, Micron, Hynix (>95% market)
    also LPDDR4(X) on mobile
    ```

!!! warning "Same bank is mandatory"
    All aggressors must map to the same bank so they contend on one row buffer and
    each access re-activates a row. Spreading aggressors across banks does not
    stress any single TRR counter and yields no flips.

## Mitigation

- **Larger / smarter TRR samplers** and **per-bank counters** track more
  aggressors (still bypassable by enough sides / [Blacksmith](blacksmith.md)).
- **Increased refresh rate** and **ECC** reduce or correct flips.
- **DDR5 on-die refresh-management (RFM)** raises the bar.

## References

- Frigo et al. *TRRespass: Exploiting the Many Sides of Target Row Refresh.* IEEE S&P 2020 — <https://download.vusec.net/papers/trrespass_sp20.pdf>
- VUSec. *TRRespass.* — <https://www.vusec.net/projects/trrespass/>
