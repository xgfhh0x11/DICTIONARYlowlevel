# DeepHammer

> Use targeted Rowhammer bit flips on a quantized DNN's weights to drive its inference accuracy down to random-guess level — a hardware fault attack that "depletes the intelligence" of a deployed model in minutes.

## Mechanism

!!! note "A few weight bits decide the whole model"
    A quantized DNN stores weights as small integers (e.g. 8-bit). A handful of
    those bits — especially high-order/sign bits of sensitive weights — dominate a
    weight's magnitude, and a small set of such weights dominates the model's
    accuracy. DeepHammer (Yao, Rakin, Fan) frames the attack as: search the model
    for the **most vulnerable weight bits**, then use Rowhammer to flip exactly
    those bits in the victim process's memory so that inference collapses to
    chance-level accuracy.

    Two halves make it work:

    1. **Vulnerable-bit search.** An aggressive search over the model identifies a
       *chain* of bit flips that maximally degrades accuracy while remaining
       *physically flippable* under Rowhammer's directional and locational
       constraints (a bit can usually only flip in one direction in a given cell).
    2. **Deterministic, precise flipping.** System-level techniques place victim
       weight pages at DRAM locations where the wanted bits are flippable, then
       hammer to flip those specific bits and only those.

This builds directly on Rowhammer ([rowhammer](rowhammer.md),
[double-sided rowhammer](double-sided-rowhammer.md)) and on
[memory templating](memory-templating.md) to map where flips are possible.

## Walkthrough

**1. Profile / template memory.** Hammer the machine to learn which physical cells
flip and in which direction — the "flip profile" — exactly as for other
deterministic Rowhammer exploits (see [memory templating](memory-templating.md)).

**2. Search for a flip chain.** Given the model and the flip profile, find a small
ordered set of weight bits whose flips (each realizable at some templated
location) drive accuracy to random guess:

```text
# conceptual bit-search objective
maximize  accuracy_drop(model after flipping B)
subject to:
  every bit b in B is flippable in some templated DRAM cell
  |B| is small (few flips => fast, reliable attack)
  flip direction of b matches what that cell supports
```

**3. Place victim pages and flip.** Using memory-massaging techniques, steer the
victim's weight pages onto the templated aggressor layout, then hammer to induce
the chosen flips precisely.

??? example "Attack outcome reported by the authors"
    ```text
    targets:  12 DNN architectures, 4 datasets (multiple application domains)
    effect:   inference accuracy degraded to ~random-guess level
    time:     model tampered at run-time within a few minutes
    method:   deterministic, targeted weight bit flips via Rowhammer
    ```

!!! warning "Quantized models are the in-scope target"
    DeepHammer is demonstrated on **quantized** DNNs, where each weight is a few
    integer bits and a single bit carries large numeric weight. Full-precision
    floating-point models distribute sensitivity differently; the published
    technique targets the quantized setting.

!!! warning "Needs co-residency + flippable cells"
    The attacker must share the machine with the victim DNN process and must find
    DRAM cells that flip in the direction the search requires. Where templating
    yields no usable flips for the chosen bits, the chain cannot be realized.

## Mitigation

- Standard Rowhammer defenses (TRR, increased refresh, ECC) raise the bar for
  inducing the required flips.
- Weight integrity / redundancy: checksums or error-correcting encodings over
  model weights detect or repair tampered bits.
- Robust quantization and weight clipping reduce the impact of any single flip.

## References

- Fan Yao, Adnan Siraj Rakin, Deliang Fan. *DeepHammer: Depleting the Intelligence of Deep Neural Networks through Targeted Chain of Bit Flips.* USENIX Security 2020 — <https://www.usenix.org/conference/usenixsecurity20/presentation/yao>
- DeepHammer preprint (arXiv:2003.13746) — <https://arxiv.org/abs/2003.13746>
