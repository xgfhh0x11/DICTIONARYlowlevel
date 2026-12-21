# Spectre-BTB cross-address-space in-place

> BTB-CA-IP: the Spectre-BTB mistraining strategy where an attacker, from a **different** address space, executes a "shadow" branch at the **same virtual address** as the victim's vulnerable branch to poison the shared Branch Target Buffer.

## Mechanism

!!! note
    This is one of the four Spectre branch-poisoning mistraining strategies
    systematized by Canella et al. Two independent axes define it:

    - **Address space — cross (CA) vs same (SA).** Canella et al.: branch
      prediction buffers "are commonly indexed based on the virtual address of
      the branch instruction," so "mistraining can happen either within the
      same address space or from a different attacker-controlled process."
      *Cross*-address-space means the **attacker process** does the training,
      not the victim.
    - **Placement — in-place (IP) vs out-of-place (OP).** *In-place* means the
      training branch sits at the **same virtual address** as the victim
      branch. Because the predictor is indexed by the branch's virtual address,
      a branch at the identical address maps to the **same BTB entry** the
      victim will later consult — no address aliasing is required.

    BTB-CA-IP is therefore: the attacker maps and executes a branch at the
    **same virtual address** the victim's indirect branch occupies, but in the
    attacker's **own process**, installing a target into the shared,
    domain-unpartitioned BTB. When the victim runs its indirect branch at that
    address, it reads the attacker-installed mapping and speculatively jumps to
    the chosen gadget. Canella et al. name this "Executing a shadow branch in a
    different process (cross-address-space in-place)." This was the strategy of
    the **original** Spectre-v2 demonstration: Spectre-BTB "was initially
    demonstrated on Intel, AMD, and ARM CPUs using a cross-address-space
    in-place mistraining strategy."

    Note this requires that the predictor not fully tag entries by address
    space and that the attacker can place a branch at the matching virtual
    address. Specific indexing/tagging bit details are microarchitecture-
    dependent and not fully reverse-engineered in the source.

## Walkthrough

This is a *strategy*; the end-to-end leak (poison BTB → victim indirect branch
mispredicts → FLUSH+RELOAD) is described in
[Spectre-BTB](spectre-btb.md). BTB-CA-IP specifies only **how the poisoning
branch is placed**:

1. **Match the victim's branch address.** Arrange the attacker process so a
   branch instruction lives at the **same virtual address** as the victim's
   vulnerable indirect branch (e.g. by mapping the same executable / aligning
   the gadget so the branch site coincides).

```text
victim   @ 0x...555000:  call *fnptr          # vulnerable indirect branch
attacker @ 0x...555000:  jmp  disclosure_gadget   # shadow branch, SAME vaddr
```

2. **Train from the attacker process.** Repeatedly execute the shadow branch so
   the shared BTB entry for that virtual address points at the gadget.

3. **Yield to the victim and trigger.** Let the victim (sharing the physical
   core) run its indirect branch; it inherits the poisoned target and
   transiently executes the gadget.

4. **Recover.** Decode the secret via FLUSH+RELOAD as in the base technique.

??? example "Where it sits in the taxonomy (Canella et al., Table 2)"
    ```
                       in-place (IP)            out-of-place (OP)
    same-addr (SA)     victim branch            congruent branch, same process
    cross-addr (CA)    shadow branch  <-- HERE  congruent branch, other process
                       (same vaddr, other proc) (different/aliasing vaddr)
    ```
    Compare [BTB-CA-OP](spectre-btb-cross-address-space-out-of-place.md), which
    trains from another process via a branch at a **different (congruent)**
    address rather than the same one.

## Mitigation

Because the attacker trains from a **separate, less-privileged context**, the
cross-domain indirect-branch controls apply directly: **IBPB** flushes the BTB
on context switch into the victim domain, **IBRS/eIBRS** prevent less-privileged
branches from influencing privileged ones, **STIBP** stops cross-hyperthread
sharing, and **retpoline** removes the vulnerable indirect branch entirely. See
[Spectre-BTB](spectre-btb.md) for details.

## References

- [Canella, Van Bulck, Schwarz et al., "A Systematic Evaluation of Transient Execution Attacks and Defenses" (USENIX Security 2019 / arXiv:1811.05441)](https://arxiv.org/abs/1811.05441)
- [Kocher et al., "Spectre Attacks: Exploiting Speculative Execution" (IEEE S&P 2019 / arXiv:1801.01203)](https://arxiv.org/abs/1801.01203)
