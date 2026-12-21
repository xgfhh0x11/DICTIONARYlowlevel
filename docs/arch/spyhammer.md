# SpyHammer

> Using Rowhammer as a temperature side channel: the rate of induced bit flips correlates monotonically with DRAM temperature, so hammering your own memory reveals the ambient temperature.

## Mechanism

!!! note
    A DRAM cell's Rowhammer bit-error rate (BER) is strongly and monotonically
    correlated with temperature: as temperature rises, a cell's RowHammer BER
    consistently increases (or decreases), sensitive to swings as small as ±1 °C.
    Some vulnerable cells ("canary cells") flip at exactly one temperature point.
    By hammering only its *own* memory and observing which and how many cells
    flip, an attacker infers the DRAM temperature — and hence ambient/system
    temperature — without corrupting any victim memory or modifying the system.
    This turns a destructive fault primitive into a passive sensing channel.

## Walkthrough

The attacker hammers a known set of its own rows and counts flips, then maps the
flip count to temperature using a model built during enrollment:

```text
metric: BER = bit errors per row, measured by hammering attacker-owned rows
build a polynomial-regression model from characterization data
map observed BER -> inferred temperature
```

??? example "Characterization and accuracy"
    - Characterized 12 real DDR4 modules (120 chips) from four manufacturers, at
      1 °C resolution over 50–95 °C.
    - Variant 1 (relative temperature, no prior access to the victim module):
      model built from a same-model/same-date module; error ±3.5 °C at the 90th
      percentile.
    - Variant 2 (absolute temperature, prior characterization of the victim
      module): error < ±2.5 °C at the 90th percentile.
    - Canary-cell optimization: enroll cells that flip at exactly one temperature
      point, then monitor only those few cells — drastically reducing the number
      of DRAM accesses required.

Use cases include inferring server peak-utilization, vehicle/engine state, or
home occupancy via room temperature.

## Mitigation

Anything that suppresses Rowhammer flips (ECC, refresh management, TRR/PRAC) also
suppresses the channel. Keeping DRAM temperature stable or restricting precise
flip-count observation reduces signal.

## References

- [SpyHammer: Understanding and Exploiting RowHammer under Fine-Grained Temperature Variations (arXiv:2210.04084)](https://arxiv.org/abs/2210.04084)
