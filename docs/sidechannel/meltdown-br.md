# Meltdown-BR

> Bound Range Exceeded (#BR) leak: an exception-driven bounds-check bypass that transiently encodes out-of-bounds secrets in the window after a hardware bound check (IA-32 `bound` or Intel MPX) raises #BR but before the exception retires.

## Mechanism

!!! note "Why it works"
    x86 CPUs ship dedicated hardware instructions that raise a
    **bound-range-exceeded exception (#BR)** on out-of-bounds array indices. The
    legacy IA-32 ISA defines the `bound` opcode; modern Intel CPUs add **Memory
    Protection eXtensions (MPX)** (`bndcl`/`bndcu`) for the same purpose.

    Meltdown-BR exploits the **lazy handling of the raised #BR exception**. As
    Canella et al. state, it *"exploits transient execution following a #BR
    exception to encode out-of-bounds secrets that are never architecturally
    visible."* The bound instruction signals the violation, but the CPU keeps
    transiently executing the dependent loads/encodes until #BR is actually
    delivered and the transient results are squashed. Architecturally the access
    never happens; microarchitecturally it leaves a cache footprint.

    The key classification point: *"Similar to Spectre-PHT, Meltdown-BR is a
    bounds check bypass, but instead of mistraining a predictor it exploits the
    lazy handling of the raised #BR exception."* The authors argue the
    Spectre-type label some prior work used is misleading because `bndcl`/`bndcu`
    do not exert branch-predictor pressure — *"no prediction is involved."* Hence
    Meltdown-BR is the **exception-driven alternative to Spectre-PHT**.

    Meltdown-BR is the parent #BR node; its MPX-specific leaf is
    [Meltdown-BND](meltdown-bnd.md), and the legacy/MPX combination is also
    tracked as Meltdown-MPX.

## Walkthrough

The proof-of-concept demonstrates out-of-bounds leakage through a
[Flush+Reload](flush-reload.md) covert channel for an array index protected by
either IA32 `bound` or MPX:

```c
// Conceptual Meltdown-BR. Real PoCs: https://transient.fail/
// Protect 'data[index]' with a hardware bound check that raises #BR when OOB.
//   IA-32:  bound  reg, bounds_mem      (Intel + AMD)
//   MPX:    bndcl / bndcu               (Intel only)
// 'index' is out of bounds -> #BR is raised, but transiently:
uint8_t secret = data[index];     // out-of-bounds read in the pre-#BR window
(void)probe[secret * 4096];       // encode leaked byte into cache state
// decode: time each probe[i*4096]; fastest line index == leaked secret byte
```

1. **Set up the bound check** so an out-of-bounds index triggers #BR (via legacy
   `bound` or MPX `bndcl`/`bndcu`).
2. **Transiently read + encode** the out-of-bounds byte into a 256-entry probe
   array before #BR is handled.
3. **Decode with Flush+Reload** to read back the cached probe line.

??? example "Tested CPUs (from Canella et al.)"
    ```text
    Meltdown-BR demonstrated via Flush+Reload on:
      - IA32 'bound' protection:  Intel  and  AMD
            AMD E2-2000, AMD Ryzen Threadripper 1920X
      - MPX protection:           Intel only
            Intel Skylake i5-6200U (with MPX support)
    First demonstration of a Meltdown-type transient attack exploiting delayed
    exception handling on AMD CPUs.
    ```

!!! warning
    Meltdown-BR operates within the current privilege level (an in-process
    out-of-bounds read), so KPTI/KAISER — designed for cross-privilege
    Meltdown-US — does not address it. The authors note Meltdown-type division and
    other faults gave negative results; Meltdown appears tied to *faults* (which
    can occur at any moment), not traps/aborts.

## Detection

No reliable in-victim signal — the out-of-bounds read leaves no architectural
state. Static analysis can flag `bound`/`bndcl`/`bndcu` checks followed by
attacker-controlled accesses lacking a serializing barrier.

## Mitigation

- **Serializing instruction after the bound check** (e.g. `lfence` after the
  bound/MPX check) limits transient execution. Canella et al. caution this is
  only a partial fix: with serializing instructions after a bounds check they
  could still leak on Intel and ARM via the TLB through a single memory access.
- **Do not rely on `bound`/MPX as a security boundary** for untrusted indices;
  Intel MPX is deprecated.

## References

- [A Systematic Evaluation of Transient Execution Attacks and Defenses (Canella et al., USENIX Security 2019)](https://gruss.cc/files/transientsok.pdf)
- [arXiv:1811.05441 — A Systematic Evaluation of Transient Execution Attacks and Defenses](https://arxiv.org/abs/1811.05441)
- [transient.fail — classification tree and proofs-of-concept](https://transient.fail/)
