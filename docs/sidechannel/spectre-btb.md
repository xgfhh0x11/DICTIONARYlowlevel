# Spectre-BTB

> Spectre Variant 2 / Branch Target Injection: poison the Branch Target Buffer so a victim's **indirect** branch speculatively jumps to an attacker-chosen gadget.

## Mechanism

!!! note
    To predict the destination of an **indirect** branch (a `jmp`/`call`
    through a register or memory operand) before the operand is available, the
    CPU caches recently-seen branch→target associations in the **Branch Target
    Buffer (BTB)**. Per Canella et al., for direct branches "the CPU indexes
    the BTB using a subset of the virtual address bits of the branch
    instruction"; for indirect branches CPUs "use different mechanisms ... which
    may take into account global branching history accumulated in the BHB when
    indexing the BTB."

    The invariant Spectre-BTB exploits: the BTB is **not partitioned per
    security domain** and is indexed by only a *subset* of address bits, so an
    attacker can install a branch→target mapping that the victim's indirect
    branch then consults. Where Spectre-PHT only flips a branch *direction*
    (constraining transient execution to a nearby mispredicted path),
    Spectre-BTB redirects transient control flow to an **arbitrary destination**.
    Canella et al.: "Spectre-BTB allows redirecting transient control flow to an
    arbitrary destination." This enables ROP-style chaining of victim "gadgets"
    in the transient domain, abusing BTB poisoning instead of an application
    vulnerability — the speculative analogue of return-oriented programming.

## Walkthrough

1. **Locate the victim indirect branch and a disclosure gadget.** Find an
   indirect `call`/`jmp` in the victim (e.g. through a function pointer or
   vtable) and a gadget in the victim's address space that performs a
   secret-dependent memory access (the same `array[secret * stride]` shape as
   Spectre-v1).

2. **Poison the BTB.** Execute branches so the predictor associates the
   victim's indirect-branch site with the gadget's address. Kocher et al.:
   the attacker "mistrains the branch predictor with malicious destinations"
   so speculation "continues at a location chosen by the adversary." How the
   poisoning branch is placed (same vs different address space, same vs
   congruent virtual address) is the *mistraining strategy* — see the four
   sub-techniques below.

```text
attacker:  repeatedly execute branch(es) that install
           BTB[ index(victim_indirect_br) ] -> &disclosure_gadget
victim:    call *fnptr;     // operand not yet resolved
           # CPU speculatively jumps to disclosure_gadget
```

3. **Transient leak + recover.** The victim's indirect branch mispredicts into
   the gadget, which transiently reads a secret and touches a probe array.
   The misprediction is squashed architecturally, but the cache footprint
   persists and is read back with FLUSH+RELOAD.

```c
flush(probe);                  // evict probe array
victim_indirect_call();        // mispredicts into poisoned gadget target
reload_and_time(probe);        // cached line reveals leaked byte
```

??? example "Identification (Canella et al. / Kocher et al.)"
    ```
    Variant:        Spectre Variant 2 (Branch Target Injection)
    CVE:            CVE-2017-5715
    Predictor:      Branch Target Buffer (BTB), indirect-branch prediction
    Effect:         transient control-flow hijack to an arbitrary in-victim target
    Demonstrated:   Intel, AMD, ARM (Kocher et al., cross-address-space in-place)
    ```

## Detection

As with all transient-execution attacks, the misprediction is rolled back
architecturally; only noisy microarchitectural proxies (branch-misprediction
and cache-miss counters) are observable. Defense is preventive.

## Mitigation

Per Canella et al., Intel and AMD extended the ISA with three indirect-branch
controls:

- **IBRS** (Indirect Branch Restricted Speculation) — "prevents indirect
  branches executed in privileged code from being influenced by those in less
  privileged code."
- **STIBP** (Single Thread Indirect Branch Prediction) — "restricts sharing of
  branch prediction mechanisms among code executing across hyperthreads."
- **IBPB** (Indirect Branch Predictor Barrier) — "prevents code that executes
  before it from affecting the prediction of code following it by flushing the
  BTB."

Google's **retpoline** "replaces indirect branches with return instructions, to
prevent branch poisoning," speculating into a benign trap via the RSB. On
Skylake and newer Intel proposes **enhanced IBRS (eIBRS)** as a hardware
Spectre-BTB defense (retpoline can conflict with CET on CET-capable CPUs).

!!! warning
    eIBRS/CSV2 isolate injected *targets* across privilege domains but do not
    isolate the global branch *history*; history-based poisoning
    (Branch History Injection) can still steer in-domain indirect branches.
    See [Branch History Injection](branch-history-injection.md) and
    [Retbleed](retbleed.md).

## References

- [Kocher et al., "Spectre Attacks: Exploiting Speculative Execution" (IEEE S&P 2019 / arXiv:1801.01203)](https://arxiv.org/abs/1801.01203)
- [Canella, Van Bulck, Schwarz et al., "A Systematic Evaluation of Transient Execution Attacks and Defenses" (USENIX Security 2019 / arXiv:1811.05441)](https://arxiv.org/abs/1811.05441)
