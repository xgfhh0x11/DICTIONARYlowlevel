# Branch History Buffer fingerprinting

> Read out the global Branch History Buffer (BHB) — the CPU's rolling fingerprint of the last ~29 taken branches — by probing how an indirect branch mispredicts, leaking recent control flow 2 bits at a time.

## Mechanism

!!! note "Why it works"
    Modern cores predict indirect branches using **global branch history**: a small
    register, the **Branch History Buffer (BHB)**, that folds together the recent
    sequence of taken branches and indexes into the branch target predictor. Two
    different paths to the *same* indirect branch produce *different* BHB states, and
    therefore can resolve to *different* predicted targets — this is what makes
    history-based prediction accurate.

    The invariant the attacker abuses: the BHB is a **deterministic, lossy
    accumulator of control flow.** On Intel (Project Zero's reverse engineering) each
    taken branch updates it as a left-shift-by-2 plus XOR-fold of source/destination
    address bits:

    ```text
    bhb_state <<= 2;
    bhb_state ^= (dst & 0x3f);
    bhb_state ^= (src & 0xc0) >> 6;
    ... (further folding of higher src/dst bits)
    ```

    Because only **2 bits** of new information enter per branch and the buffer
    saturates after about the **last 29 taken branches**, the BHB is a compact,
    *measurable* summary of where the program has just been. By controlling a probe
    branch and watching whether it mispredicts, an attacker recovers the BHB state —
    i.e. **fingerprints recent control flow** — without reading any memory.

This is the same global-history substrate that [indirect branch predictor
mistraining](indirect-branch-predictor-mistraining.md) and
[Spectre-BTB](../sidechannel/spectre-btb.md) poison; here it is *read* rather than
*written*.

## Walkthrough

**1. Establish a two-target probe branch.** Place an indirect branch that history
disambiguates between target A and B. Its prediction depends on the current BHB.

```c
// Two architectural paths reach the same indirect call site; which target
// is predicted depends on the BHB accumulated along the path taken.
void (*fp)(void) = choose_target();   // indirect branch under test
fp();                                  // mispredict => slow (measure with rdtscp)
```

**2. Walk the history.** Insert a known chain of taken/not-taken conditional
branches *before* the probe, vary one history slot, and time the probe. A flip in
misprediction rate reveals 2 bits of BHB state per controlled branch slot.

```text
$ ./bhb_probe --history-len 29
slot  0: predicted=A  (history bit-pair 0b01)
slot  1: predicted=B  (history bit-pair 0b10)
...
recovered 29-branch BHB fingerprint: 3a 9c 17 ... (58 bits)
```

**3. Distinguish callers / paths.** Because distinct control-flow paths yield
distinct fingerprints, the recovered BHB acts as an identifier: a probe can tell
*which* code path a victim took, or detect a sandbox/JIT vs. native caller.

??? example "Empirical BHB depth (Project Zero)"
    ```text
    25 conditional branches before the probe: paths still distinguishable
    26 branches: processor can no longer disambiguate
    => effective history horizon ~ last 29 taken branches
    Note: some BHB bits are folded again via XOR for the BTB access;
          the exact final folding was not fully recovered.
    ```

!!! warning "Microarch specificity"
    The shift/fold pseudocode above is Intel-specific (Haswell-era reverse
    engineering); Arm and AMD use different history widths and folding. SMT siblings
    and the OS scheduler perturb the BHB — pin the thread and quiesce the core, or the
    fingerprint will be polluted by unrelated branches.

## Mitigation

- BHB-clearing barriers (e.g. Intel's `BHI_DIS_S` / IBRS-class controls, software
  BHB-flush sequences) reset global history across privilege boundaries, breaking
  both fingerprinting and BHI mistraining.
- Avoid secret-dependent control flow so the fingerprint carries nothing sensitive.

## References

- Google Project Zero, *Reading privileged memory with a side-channel* (Spectre /
  BHB reverse engineering, Jan 2018) —
  <https://googleprojectzero.blogspot.com/2018/01/>
- VUSec, *Branch History Injection (BHI / Spectre-BHB)* —
  <https://www.vusec.net/projects/bhi-spectre-bhb/>
- Y. Zhu et al., *Exploiting Inaccurate Branch History in Side-Channel Attacks*,
  USENIX Security 2025 —
  <https://www.usenix.org/system/files/usenixsecurity25-zhu-yuhui.pdf>
