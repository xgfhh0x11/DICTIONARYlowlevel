# Spectre-BTB cross-address-space out-of-place

> BTB-CA-OP: the Spectre-BTB mistraining strategy where an attacker, from a **different** address space, executes a **congruent** branch at a **different** virtual address that aliases the victim's branch in the predictor.

## Mechanism

!!! note
    This is one of the four Spectre branch-poisoning mistraining strategies
    systematized by Canella et al., defined by two axes:

    - **Address space — cross (CA).** The **attacker process**, not the victim,
      performs the training. Canella et al.: branch prediction buffers "are
      commonly indexed based on the virtual address of the branch instruction,"
      so "mistraining can happen either within the same address space or from a
      different attacker-controlled process."
    - **Placement — out-of-place (OP).** The training branch sits at a
      **different** virtual address from the victim's. The strategy works
      because, per Canella et al., "when only a subset of the virtual address is
      used in the prediction, mistraining can be achieved using a branch
      instruction at a **congruent virtual address**." A congruent branch is one
      whose address collides on the predictor's index bits even though the full
      addresses differ — i.e. it **aliases** the victim's entry in the BTB.

    BTB-CA-OP is therefore: "Executing a congruent branch in a different
    process (cross-address-space out-of-place)." The attacker does **not** need
    to place a branch at the victim's exact address (contrast
    [BTB-CA-IP](spectre-btb-cross-address-space-in-place.md)); it only needs a
    branch whose address is *congruent* — colliding on the index bits the
    predictor uses — so its installed target lands in the same BTB slot the
    victim later reads. This is the harder-to-control strategy: it depends on
    knowing which address bits index/tag the BTB.

    !!! warning
        Out-of-place BTB poisoning is **microarchitecture-dependent**. Canella
        et al. report: "On AMD and ARM, we could not demonstrate out-of-place
        BTB poisoning. Possibly, these CPUs use an unknown (sub)set of virtual
        address bits or a function of bits which we were not able to reverse
        engineer." Treat any specific index-bit claim as conceptual unless your
        target CPU's predictor has been reverse-engineered.

## Walkthrough

This is a *strategy*; the full leak chain (poison BTB → victim indirect branch
mispredicts → FLUSH+RELOAD) is in [Spectre-BTB](spectre-btb.md). BTB-CA-OP
specifies only **how the poisoning branch is placed**:

1. **Find a congruent address.** Determine (by reverse engineering or search) a
   virtual address whose predictor index bits collide with the victim's
   indirect-branch address, then place an attacker branch there in the
   attacker process.

```text
victim   @ 0x...41A000:  call *fnptr             # vulnerable indirect branch
attacker @ 0x...91A000:  jmp  disclosure_gadget  # congruent (aliasing) branch,
                                                 # DIFFERENT vaddr, other proc
```

2. **Train from the attacker process.** Repeatedly execute the congruent branch
   so its target is written into the aliased BTB slot.

3. **Yield and trigger.** The victim runs its indirect branch on the same
   physical core; the aliased entry steers it transiently into the gadget.

4. **Recover** the secret via FLUSH+RELOAD.

??? example "Where it sits in the taxonomy (Canella et al., Table 2)"
    ```
                       in-place (IP)              out-of-place (OP)
    same-addr (SA)     victim branch              congruent branch, same process
    cross-addr (CA)    shadow branch, same vaddr  congruent branch  <-- HERE
                                                  (different/aliasing vaddr, other proc)
    ```
    Contrast [BTB-CA-IP](spectre-btb-cross-address-space-in-place.md): same
    cross-process training, but using a branch at the victim's **exact** virtual
    address rather than a congruent/aliasing one.

## Mitigation

As a cross-domain strategy, it is covered by the indirect-branch controls:
**IBPB** flushes the BTB on entry to the victim domain (removing aliased
entries), **IBRS/eIBRS** isolate less-privileged influence, **STIBP** stops
cross-hyperthread sharing, and **retpoline** eliminates the vulnerable indirect
branch. See [Spectre-BTB](spectre-btb.md).

## References

- [Canella, Van Bulck, Schwarz et al., "A Systematic Evaluation of Transient Execution Attacks and Defenses" (USENIX Security 2019 / arXiv:1811.05441)](https://arxiv.org/abs/1811.05441)
- [Kocher et al., "Spectre Attacks: Exploiting Speculative Execution" (IEEE S&P 2019 / arXiv:1801.01203)](https://arxiv.org/abs/1801.01203)
