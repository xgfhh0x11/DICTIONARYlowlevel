# Spectre-PHT cross-address-space in-place

> Spectre-PHT (bounds-check bypass / Variant 1) where the Pattern History Table is mistrained from a **different attacker process** by executing a **shadow branch at the same virtual address** as the victim's conditional branch.

## Mechanism

!!! note "Why it works"
    Spectre-PHT (Spectre Variant 1) poisons the **Pattern History Table (PHT)** to
    mispredict the **direction** (taken / not-taken) of a *conditional* branch.
    Per Canella et al., "the PHT is accessed based on a combination of virtual
    address bits of the branch instruction plus a hidden Branch History Buffer
    (BHB) that accumulates global behavior for the last N branches on the same
    physical core." After "repeatedly supplying valid values of x, the PHT will
    reliably predict that this branch evaluates to true"; when the adversary then
    supplies an out-of-bounds index, the CPU "continues along a mispredicted path
    and transiently performs an out-of-bounds memory access."

    The mistraining is classified along two axes (Figure 3):

    - **Address space — SA vs CA.** Because the PHT is indexed by virtual-address
      bits of the branch, poisoning can come from the victim itself
      (same-address-space) or from **"a different attacker-controlled process"
      (cross-address-space, CA)**.
    - **Location — IP vs OP.** Using "the vulnerable branch itself (**in-place**)"
      or "a branch at a congruent virtual address (**out-of-place**)."

    **PHT-CA-IP** is **cross-address-space + in-place**: a separate attacker
    process runs a **"shadow branch" at the *same* virtual address** as the
    victim's conditional branch, so it maps to the **same PHT entry** and biases
    its direction prediction — even though the victim branch is never executed by
    the attacker.

!!! warning "Newly demonstrated strategy"
    Canella et al. note that prior Spectre-PHT attacks "rely on a
    same-address-space in-place branch poisoning strategy," but they found Intel,
    ARM, and AMD CPUs "vulnerable to all four PHT mistraining strategies,"
    making them "the first to successfully demonstrate Spectre-PHT-style branch
    misprediction attacks without prior execution of the victim branch." This
    matters for restricted adversaries — e.g. attacking "a privileged daemon
    process that does not directly accept user input," or an SGX enclave under a
    remote-attestation scheme that may run only once (defeating attacks that need
    to re-run the victim to train it in-place).

## Walkthrough

The attacker arranges its own conditional branch at the *same virtual address*
as the victim's bounds check (defeating ASLR / aligning mappings), trains it
always-taken, then lets the victim run with a malicious index:

```text
victim bounds check (vaddr V):
    if (x < len(array1)) { y = array2[array1[x] * 4096]; }   // Variant 1 gadget

attacker process, branch at the SAME vaddr V:
    repeat:  if (small_value < BIG) { ... }   // always-taken -> PHT[V] biases "taken"

# co-located on the same physical core, attacker poisons PHT entry for V;
# victim then runs with out-of-bounds x -> branch mispredicted "taken"
# -> transient OOB load of array1[x], leaked via array2[...] into a covert channel
```

Cross-process PHT poisoning is feasible because the PHT entry is selected by
(a subset of) the branch's virtual address plus BHB state, both of which the
attacker can reproduce by placing the shadow branch at the matching address and
priming the same recent-branch history.

??? example "Mistraining-strategy matrix (Canella et al., Figure 3)"
    ```text
                         in-place (IP)             out-of-place (OP)
                         (same branch addr)        (congruent branch)
    same-addr (SA)   victim runs the victim    congruent branch in the
    (intra-process)  branch itself             victim process

    cross-addr (CA)  shadow branch at SAME     congruent branch in a
    (cross-process)  vaddr, other process      different process
                     <-- THIS DOC
    ```
    PHT-CA-IP is the bottom-left cell: cross address space, in-place
    (same virtual address, different process).

## Detection

- A co-located process repeatedly executing a conditional branch mapped to the
  *same* virtual address as a sensitive victim branch.
- Branch-misprediction counters at the victim's bounds check rising under
  external load on the same physical core (SMT sibling or time-shared).

## Mitigation

For Spectre-PHT the source-supported software fix is a **speculation barrier on
the branch**: Intel and AMD "proposed to use serializing instructions like
`lfence` on both outcomes of a branch." Since serializing *every* branch
effectively disables branch prediction, Intel proposed **static analysis** to
insert `lfence` only where needed; Microsoft's MSVC `/Qspectre` and Open Source
Security Inc. use similar pattern-based insertion (Kocher showed such analyses
miss gadgets). ARM offers the **`CSDB`** barrier combined with conditional
selects/moves, and **Speculative Load Hardening (SLH)** masks the index. Note
these target the *misspeculation/leak* at the victim branch and so also defeat
cross-address-space training; PHT-flush/partition-on-switch defenses do not
generically stop same-virtual-address cross-process poisoning.

## References

- [Canella et al., "A Systematic Evaluation of Transient Execution Attacks and Defenses" (USENIX Security 2019)](https://www.usenix.org/conference/usenixsecurity19/presentation/canella)
- [arXiv:1811.05441 (extended version)](https://arxiv.org/abs/1811.05441)
- See also: [Spectre overview](spectre.md), [Spectre-PHT same-address-space in-place](spectre-pht-same-address-space-in-place.md)
