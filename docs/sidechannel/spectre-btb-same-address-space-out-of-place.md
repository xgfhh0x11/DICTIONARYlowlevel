# Spectre-BTB same-address-space out-of-place

> Spectre-BTB (branch target injection / Variant 2) mistrained *within the victim's own address space* by executing a **congruent branch at a different (aliasing) virtual address** rather than the vulnerable branch itself.

## Mechanism

!!! note "Why it works"
    Spectre-BTB (Spectre Variant 2) poisons the **Branch Target Buffer (BTB)** to
    steer transient execution to a mispredicted branch *target*. Canella et al.
    classify the mistraining along two axes (Figure 3 of the paper):

    - **Address space — SA vs CA.** Branch-prediction buffers are "commonly
      indexed based on the virtual address of the branch instruction," so the
      poisoning can originate **inside the victim's own process (same-address-space,
      SA)** or from a separate attacker process (cross-address-space, CA).
    - **Location — IP vs OP.** Either "the vulnerable branch itself (**in-place**)"
      or "a branch at a congruent virtual address (**out-of-place**)" is executed
      to train the predictor.

    **BTB-SA-OP** combines **same-address-space** with **out-of-place**: a
    *different* branch instruction, located elsewhere in the **same process**,
    trains the BTB entry that the vulnerable branch will later consult. This
    works precisely because the BTB indexes/tags entries using only a **subset of
    virtual-address bits** — so a "congruent" branch whose address shares those
    bits **aliases** onto the same predictor entry. As Canella et al. put it,
    "when only a subset of the virtual address is used in the prediction,
    mistraining can be achieved using a branch instruction at a congruent virtual
    address."

!!! warning "Aliasing is microarchitecture-specific"
    The exact address bits (or function of bits) that select a BTB entry are not
    publicly specified. Canella et al. reproduced out-of-place BTB poisoning on
    Intel but "could not demonstrate out-of-place BTB poisoning" on the AMD and
    ARM CPUs they tested, suspecting "an unknown (sub)set of virtual address bits
    or a function of bits which we were not able to reverse engineer." Treat any
    specific aliasing-bit count as conceptual unless measured on your target part.

## Walkthrough

The attacker (running code *in the victim's address space*, e.g. JIT-emitted or
sandboxed code, or an SGX host training a branch for the enclave) places a
controllable indirect branch at a **virtual address congruent** with the
victim's vulnerable branch, then repeatedly jumps it to the chosen gadget:

```text
victim vulnerable branch:   vaddr  V = 0x........XXXX
attacker shadow branch:     vaddr  S congruent to V (shares the indexing bits)

repeat:
    set jump target of S  ->  &gadget       # train the shared BTB entry
    execute branch at S                     # BTB now predicts &gadget
# later, victim executes branch at V:
#   BTB (aliased entry) predicts &gadget -> transient execution of gadget
```

This was used by SGXPectre (Chen et al.), which Canella et al. cite as
extracting "secrets from Intel SGX enclaves using either a cross-address-space
in-place or **same-address-space out-of-place** BTB poisoning strategy" — the
host process trains a congruent branch to poison the enclave's indirect branch.

??? example "Mistraining-strategy matrix (Canella et al., Figure 3)"
    ```text
                         in-place (IP)             out-of-place (OP)
                         (same branch)             (congruent branch)
    same-addr (SA)   victim runs the victim    congruent branch in the
    (intra-process)  branch itself             SAME process  <-- THIS DOC

    cross-addr (CA)  shadow branch at same     congruent branch in a
    (cross-process)  vaddr, other process      different process
    ```
    BTB-SA-OP is the top-right cell: same address space, out-of-place.

## Detection

- Indirect-branch misprediction counters rising at the victim branch while a
  *different* in-process call site is hot is a signature of aliasing-based
  training.
- For enclaves: untrusted host code repeatedly exercising an indirect branch at
  an address congruent with an enclave branch.

## Mitigation

- **retpoline** — removes BTB target prediction at the protected indirect branch
  entirely, so a congruent aliasing entry cannot steer it.
- **IBRS / enhanced IBRS** — eIBRS is the hardware Spectre-BTB control on newer
  Intel CPUs.
- **IBPB** — flushes the BTB at domain entry; effective only if the poisoning
  branch executes *before* the barrier (it does not stop training that occurs
  after entry in the same domain).
- **STIBP** — prevents cross-SMT BTB sharing (orthogonal to in-process aliasing).

Because the trainer and victim share an address space, BTB flush/partition
defenses keyed to domain crossings can be bypassed if the congruent branch runs
after the barrier.

## References

- [Canella et al., "A Systematic Evaluation of Transient Execution Attacks and Defenses" (USENIX Security 2019)](https://www.usenix.org/conference/usenixsecurity19/presentation/canella)
- [arXiv:1811.05441 (extended version)](https://arxiv.org/abs/1811.05441)
- See also: [Spectre overview](spectre.md), [Spectre-BTB](spectre-btb.md)
