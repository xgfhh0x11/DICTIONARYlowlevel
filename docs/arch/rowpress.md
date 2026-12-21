# RowPress

> Inducing DRAM bit flips by keeping an aggressor row *open* for a long time, rather than repeatedly opening and closing it as in Rowhammer.

## Mechanism

!!! note
    Rowhammer flips bits by *repeatedly activating* an aggressor row (many
    open/close cycles per refresh window). RowPress exploits a distinct physical
    effect: keeping the aggressor row **open** for a long aggregate time — a long
    "aggressor row on time" (**tAggON**) — disturbs physically nearby rows enough
    to flip their bits. Because the disturbance accumulates with *open time*
    rather than *activation count*, lengthening tAggON sharply reduces the number
    of activations needed to flip a bit, by one to two orders of magnitude under
    realistic conditions. In the extreme, a flip can occur when an adjacent row is
    activated only **once**, given a sufficiently long tAggON.

RowPress and Rowhammer are complementary read-disturbance phenomena: a defense
tuned purely to activation *counts* can miss RowPress, which instead depends on
how long rows stay open.

## Walkthrough

RowPress is driven by issuing accesses that keep the aggressor row open longer
between precharges — for example by interleaving many column reads to the same
open row, or by manipulating the access pattern so the memory controller delays
closing it. Conceptually, instead of:

```
ACT row_a ; READ ; PRE ; ACT row_a ; READ ; PRE ; ...   (Rowhammer: short tAggON)
```

RowPress favours:

```
ACT row_a ; READ ; READ ; READ ; ... (hold open) ; PRE  (long tAggON)
```

The original study characterized the effect on 164 real DDR4 DRAM chips and
reported two findings that matter for exploitation and for defenders:

??? example "Characterization findings"
    - Increasing tAggON cuts the activations needed for a flip by one to two
      orders of magnitude.
    - The effect **worsens as DRAM process node shrinks**.
    - The effect **worsens at higher temperature** — the opposite trend from some
      Rowhammer behaviour, so temperature is a distinguishing signal.

## Mitigation

Mitigations that only count activations (some TRR variants) do not directly
account for long row-open times. The authors note that defenses must consider
row-open duration; refresh-management schemes that bound disturbance per refresh
window regardless of access shape are more robust. An artifact is published for
reproduction.

## References

- [RowPress: Amplifying Read Disturbance in Modern DRAM Chips (ISCA 2023, SAFARI PDF)](https://people.inf.ethz.ch/omutlu/pub/RowPress_isca23.pdf)
- [RowPress (extended version, arXiv:2306.17061)](https://arxiv.org/abs/2306.17061)
- [RowPress artifact (CMU-SAFARI, GitHub)](https://github.com/CMU-SAFARI/RowPress)
