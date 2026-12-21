# Demote+Reload

> A cross-core cache side channel (a Flush+Reload analog) that uses `cldemote` for the eviction step, achieving the highest measured channel capacity at 15.48 Mbit/s.

## Mechanism

The attacker `cldemote`s a shared cache line from L1 down to L3. If the victim accesses the line it is reloaded into L1; the attacker then *times a reload* of the same line (the timed operation) — a fast reload means it was already in L1 (victim accessed), a slow reload means it stayed in L3 (no access).

!!! note
    This follows exact Flush+Reload semantics but substitutes `cldemote` for `clflush`, so the line is demoted to L3 rather than flushed to DRAM. The result is a 60.7% smaller "blind spot" and higher bandwidth (15.48 Mbit/s, 64.3% above Flush+Reload, per the NDSS 2025 paper). Because detection depends on the victim's L1 load, attacker and victim must run on the same physical core (SMT), and read-only shared memory with the victim is required.

## Walkthrough

1. **Share.** Map a victim library page read-only.
2. **Demote.** `cldemote` the target line.
3. **Let the victim run.**
4. **Reload.** `mov` from the line bracketed by `rdtscp` to time the reload; classify hit/miss.

The paper applies Demote+Reload to an AES T-table attack (outperforming the other techniques), an inter-keystroke timing attack, and shows it can amplify power side-channel leakage.

## Detection

The reload step still induces L1 fills; the demote itself is quieter than a flush. Overall detectability is similar to Flush+Reload.

## Mitigation

Disable SMT; restrict/penalize `cldemote`. Flush-based mitigations do not directly cover demote variants. No vendor fix confirmed.

## References

- [A Systematic Evaluation of Novel and Existing Cache Side Channels (NDSS 2025)](https://www.ndss-symposium.org/ndss-paper/a-systematic-evaluation-of-novel-and-existing-cache-side-channels/)
- [Paper PDF (Rauscher et al.)](https://fabianrauscher.com/papers/demote.pdf)
