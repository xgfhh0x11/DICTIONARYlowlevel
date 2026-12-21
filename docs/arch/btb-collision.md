# BTB Collision

> Two different branches map to the same Branch Target Buffer entry because the BTB indexes and tags on only *partial* address bits — the aliasing that makes cross-address-space Spectre v2 mistraining possible.

## Mechanism

!!! note "Why it works"
    The BTB is a finite, set-associative structure: a branch's address is folded
    into a small **index** (selecting a set) and a small **tag** (checked within
    the set). To save area and latency, neither uses the full virtual address —
    the index is a few low bits and the tag is a *partial* (folded/hashed) tag.
    Complete address resolution is unnecessary for a *predictor*: a wrong guess is
    just corrected when the branch resolves, so designers deliberately accept
    aliasing.

    Consequently two branches whose addresses agree in the indexed/tagged bits but
    differ in the truncated upper bits land in the **same entry**. One branch's
    learned target is then served for the other. When the two branches live in
    different processes or privilege levels, this becomes a security boundary
    crossing rather than a mere misprediction.

In the Spectre v2 paper, Kocher et al. observed that for mistraining "only the
virtual addresses need to be mimicked" — a direct consequence of partial-bit
indexing. The Indirector reverse-engineering of recent Intel cores found the
indirect predictor folds history into a **9-bit index** and an **11-bit tag**,
with "10 bits of the tag directly XORed with the PC bits," and each table is
**2-way set-associative with 512 entries per way** — small enough that collisions
are easy to provoke deliberately.

## Walkthrough

The goal is to find two virtual addresses that collide in the same BTB entry,
which is the prerequisite for installing a poisoned target (see
[Branch Target Buffer Poisoning](branch-target-buffer-poisoning.md)).

**1. Pick a victim branch VA and enumerate candidate "colliding" VAs** that share
the low index bits but differ above them:

```text
victim_branch_va = 0x...._XYZ          # low bits select the BTB set
for hi in 0..K:                        # vary only the truncated upper bits
    cand = (hi << HIGH_SHIFT) | (victim_branch_va & LOW_MASK)
    test_collision(cand, victim_branch_va)
```

**2. Test for collision empirically.** Train the candidate to a known target,
execute the victim, and check whether the victim mispredicts to the candidate's
target (timing or a marker gadget reveals it):

```text
function test_collision(cand, victim):
    train branch@cand -> marker_target  (repeat to lock the entry)
    execute branch@victim
    if victim transiently executed marker_target:
        return COLLIDES        # cand and victim share a BTB entry
```

**3. For indirect branches, also match the global history (BHB).** Folding makes
the *effective* index depend on history, so identical low PC bits are not enough:

```text
$ ./btb-collide --victim 0x5555_5555_1080
matched VA 0x1080 (same low 12 bits), BHB replayed: COLLIDES
control VA 0x2080 (differs in low bits):              no collision
```

!!! warning "Collisions are model-specific"
    Index width, tag folding, history length, and whether SMT-thread/core-ID is
    part of the tag all vary by microarchitecture. A collision recipe that works on
    one core may need re-derivation (e.g. via
    [Branch History Buffer Fingerprinting](branch-history-buffer-fingerprinting.md))
    on another.

## Mitigation

- **IBPB** flushes predictor state so cross-context collisions cannot persist
  across a privilege/context boundary.
- **Retpoline** sidesteps the BTB entirely for indirect branches, making
  collisions irrelevant to those sites.
- Larger / fully-tagged predictors and including a security-domain tag reduce
  unintended aliasing, at area/latency cost.

## References

- Paul Kocher et al. *Spectre Attacks: Exploiting Speculative Execution.* IEEE S&P 2019 — <https://www.cs.sfu.ca/~ashriram/Courses/CS7ARCH/papers/Kocher-security-2019.pdf>
- Luyi Li et al. *Indirector: High-Precision Branch Target Injection Attacks.* USENIX Security 2024 — <https://www.usenix.org/system/files/usenixsecurity24-li-luyi.pdf>
