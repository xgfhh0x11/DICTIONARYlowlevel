# RSB Poisoning (ret2spec)

> Poison the Return Stack Buffer so that a `ret` speculatively jumps to an attacker-chosen address: by overflowing the RSB (recursion) or by sharing it across an SMT sibling, returns mispredict to a gadget that leaks memory through a cache covert channel.

## Mechanism

!!! note "Why it works"
    Modern CPUs predict the target of a `ret` with a dedicated **Return Stack
    Buffer (RSB)** — a small hardware **stack** (commonly 16 entries on Intel)
    that mirrors the software call stack: every `call` pushes the return address,
    every `ret` pops and predicts it. The prediction is consumed
    **speculatively**, before the real return address is loaded from memory.

    The RSB is a fixed-size circular structure, and that is the flaw:

    - **Overflow (same process):** if a program recurses deeper than the RSB
      has entries, early entries are overwritten. When the recursion unwinds,
      the deepest `ret`s find **stale / wrong** predicted targets and
      speculatively execute at the overwritten address — an address the
      attacker chose by controlling the deep call pattern.
    - **Underflow / cross-context:** if more `ret`s execute than `call`s
      tracked, the RSB underflows; predictions then come from a **stale**
      entry. Because the RSB is **shared between SMT siblings** (and not flushed
      on context switch on the studied parts), one thread can **poison** the
      entries the victim thread will pop, steering the victim's speculative
      returns into an attacker-controlled location.

    The mispredicted `ret` runs a speculative gadget that loads secret-dependent
    data into the cache; the result is recovered with
    [Flush+Reload](flush-reload.md). The technique gives Spectre-class
    capabilities — speculative arbitrary read — using only returns, and was
    introduced concurrently as **ret2spec** (Maisuradze & Rossow, CCS 2018) and
    **Spectre Returns!** (Koruyeh et al., WOOT 2018).

## Walkthrough

The same-process overflow variant needs no privileged setup — deep recursion is
the priming primitive:

```c
// Conceptual: recurse past the RSB depth to leave stale predicted targets,
// then return through a window where the architectural target differs from
// the (attacker-influenced) predicted target.
void recurse(int depth) {
    if (depth == 0) {
        // base case: by here the RSB has been overwritten beyond its 16 slots
        return;                 // this ret mispredicts to a stale target
    }
    recurse(depth - 1);
    // speculative window on the return path: gadget runs at predicted target
}
```

The cross-context (SMT) variant poisons the sibling's RSB, then lets the victim
return:

```text
1. POISON  : attacker thread executes a call/ret pattern that fills RSB entries
             with addresses pointing at a chosen speculative gadget.
2. CO-RUN  : victim thread on the SMT sibling executes a `ret`; the shared RSB
             supplies the poisoned target.
3. LEAK    : victim speculatively runs the gadget, touching a probe array at an
             index derived from secret data.
4. RECOVER : attacker Flush+Reloads the probe array to read out the secret.
```

??? example "Demonstrated capabilities (ret2spec / Spectre Returns)"
    ```text
    RSB depth (Intel)   : ~16 entries -> recursion past 16 frames overwrites it
    Misspeculation      : `ret` predicted target != architectural return addr
    Covert channel      : Flush+Reload over a 256-entry probe array
    Shown               : speculative reads of process memory; enumeration of
                          mapped pages; relevance to breaking ASLR.
    Relation            : same RSB structure later abused across privilege
                          boundaries by Retbleed (USENIX 2022).
    ```

## Detection

- No reliable in-band detector; the speculative work is squashed and leaves
  only a cache footprint. Indirect signals include unusually deep recursion
  combined with tight Flush+Reload probe loops.

## Mitigation

- **RSB stuffing / "RSB filling":** on context switch and at kernel entry,
  overwrite all RSB entries with a benign trap address so underflow cannot fall
  through to stale/poisoned targets.
- Microcode/IBRS-class controls and disabling SMT remove the cross-sibling
  poisoning path.
- Speculation barriers (`lfence`) on sensitive return paths and constant-time
  code reduce exploitable gadgets.
- See the cross-boundary escalation in [Retbleed](retbleed.md) and the broader
  [Spectre](spectre.md) / [Spectre-BTB](spectre-btb.md) family.

## References

- [ret2spec: Speculative Execution Using Return Stack Buffers (CCS 2018, PDF)](https://christian-rossow.de/publications/ret2spec-ccs2018.pdf)
- [ret2spec (arXiv:1807.10364)](https://arxiv.org/abs/1807.10364)
- Koruyeh, Khasawneh, Song, Abu-Ghazaleh, "Spectre Returns! Speculation Attacks using the Return Stack Buffer," USENIX WOOT 2018 (concurrent work).
