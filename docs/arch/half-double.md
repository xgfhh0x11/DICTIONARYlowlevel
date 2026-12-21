# Half-Double

> Distance-2 Rowhammer: given consecutive rows A-B-C, flip the *far* victim C by hammering far aggressor A many times plus near aggressor B a few times — coupling reaches beyond immediate neighbours and slips past TRR.

## Mechanism

!!! note "Rowhammer coupling is a function of distance, not strictly adjacency"
    The classic model says disturbance is strongest in the row *immediately* next
    to an aggressor. Half-Double shows the effect also propagates to **distance-2**
    rows through a non-linear gating effect in the silicon. Take three consecutive
    rows A, B, C: directing a very large number of accesses to **A** (the far
    aggressor), combined with just a handful — dozens — of accesses to **B** (the
    near aggressor), induces flips in **C** (the victim) two rows away.

    As cell geometries shrink, the electrical coupling responsible for Rowhammer
    becomes stronger and longer-ranged, so distances of two (and conceivably more)
    matter. This breaks an assumption baked into many defenses.

It generalises [Rowhammer](rowhammer.md) and [double-sided](double-sided-rowhammer.md)
hammering, and is a key reason TRR-style mitigations (see [TRRespass](trrespass.md),
[many-sided](many-sided-rowhammer.md)) are insufficient.

## Walkthrough

**1. Identify a row triple A-B-C.** Using the recovered DRAM mapping, find three
consecutive same-bank rows.

```text
rows (same bank):  A (N-2)   B (N-1)   C = victim (N)
                   far       near      target
```

**2. Apply the asymmetric access pattern.** Hammer A heavily; touch B lightly.

```text
loop:
    access(A) x many        # far aggressor, the bulk of activations
    access(B) x ~dozens     # near aggressor, a light tap
    -> disturbance reaches C two rows away
```

**3. Read out flips in C.** Check the distance-2 victim for bit flips and exploit
as usual (PTE/secret corruption).

??? example "TRR becomes the accomplice"
    ```text
    The USENIX'22 paper shows TRR actively *facilitates* Half-Double:
    the mitigative refresh that TRR issues in response to the far aggressor A
    turns its recipient row (the near neighbour B) into the second aggressor.
    "The cure becomes the disease" - the refresh co-conspires with A to flip C.
    ```

!!! warning "Defeats adjacency-only defenses"
    Mitigations that assume "only the immediate neighbour is at risk" — including
    naive TRR implementations and some refresh heuristics — can be bypassed
    because the victim is not adjacent to the most-hammered row, and TRR's own
    refresh can supply the near-aggressor activity.

## Mitigation

- **Distance-aware TRR / refresh management** that accounts for distance-2 (and
  beyond) coupling.
- **Increased refresh rate** shortens the leakage window.
- **ECC** corrects single-bit flips (multi-bit and side effects remain).

## References

- Kogler et al. / Google. *Introducing Half-Double: New hammering technique for DRAM Rowhammer bug.* Google Online Security Blog, May 2021 — <https://security.googleblog.com/2021/05/introducing-half-double-new-hammering.html>
- *Half-Double: Hammering From the Next Row Over* (USENIX Security 2022) — <https://www.usenix.org/conference/usenixsecurity22/presentation/kogler-half-double>
