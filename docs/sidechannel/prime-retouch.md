# Prime+Retouch

> Leak victim cache accesses by reading the **replacement-policy metadata** (Tree-PLRU) instead of the data itself — so the victim's lines are never evicted, defeating eviction-based and locking/prefetch defenses.

## Mechanism

!!! note "Why it works"
    A set-associative cache must decide *which* line to evict on a miss. Many
    CPUs use **Tree-PLRU**: a small binary tree of bits per set that points away
    from the most-recently-used way and toward the next eviction victim. Every
    access — hit or miss — flips the tree bits along the path to the accessed
    way. Crucially, this metadata is **shared** by all lines in the set and is
    updated even on a plain **cache hit** that evicts nothing.

    Prime+Retouch exploits that the metadata is a shared side effect of accesses
    that leave the *data* untouched. The attacker primes the set so it owns all
    ways, then "**retouches**" its own lines in a chosen order to drive the PLRU
    tree into a known state. If the victim then accesses the set — even just
    hitting a line already present — it perturbs the PLRU bits. The attacker
    detects this not by a slow reload of evicted data, but by observing *which
    of its own lines the policy now selects as the next victim*. The invariant:
    *the replacement metadata encodes recent accesses to the set, so reading it
    back leaks the victim's access without ever evicting the victim's data.*

Because nothing is evicted, the three defining properties (Lee, Sang, Kim,
arXiv 2024) are: (1) it causes **no eviction of the victim's data**, bypassing
mitigations that prevent victim-line eviction (e.g. cache locking / preloading);
(2) it needs **minimal synchronization** — only a single memory access to the
attacker's pre-primed lines; and (3) it **leaks via non-shared memory**, yet
works *because the underlying eviction metadata is shared*. The authors
demonstrate it on Intel x86 and Apple M1, including against protected AES inside
SGX.

## Walkthrough

Conceptually, two phases over a single set:

```text
PRIME   : access W attacker lines L0..L_{W-1} so they occupy every way and
          drive the Tree-PLRU into a known, attacker-chosen state.
(victim runs — it HITS or brings in a line in this set, flipping PLRU bits;
 no attacker line need be evicted)
RETOUCH : access (re-touch) a single, carefully chosen attacker line so the
          PLRU update reveals whether the victim had perturbed the tree.
          The observed eviction-victim selection differs depending on whether
          the victim accessed the set.
```

A "PLRU-aware retouch" picks exactly the line whose treatment by the policy is
diagnostic, so a *single* attacker access distinguishes "victim accessed the
set" from "victim did not":

```c
// sketch — one set, W ways; es[] = W congruent attacker lines
prime_set(es, W);          // own all ways; set Tree-PLRU to a known state

victim_window();           // victim may HIT a line in this set (no eviction)

// retouch one diagnostic line and infer victim activity from PLRU behaviour
int leaked = plru_aware_retouch(es);   // 0/1 = victim touched this set or not
```

The signal is the **metadata transition**, not a DRAM-refill latency gap, which
is why classic mitigations miss it.

!!! warning "Hardware-specific"
    Prime+Retouch depends on the exact replacement policy (Tree-PLRU here) and
    how it updates on hits. The diagnostic line and retouch order are tuned per
    microarchitecture; the published results cover specific Intel and Apple M1
    cache configurations rather than all CPUs.

## Mitigation

- **Randomize or partition the replacement metadata** so per-set PLRU state is
  not a stable, attacker-readable channel.
- **Constant-time code alone is insufficient** here: the paper's point is that
  it can be combined with the leak; defenses must also remove the shared
  metadata channel, not just prevent data eviction.
- Note that **cache locking and prefetch/preloading defenses do not help**,
  since Prime+Retouch never evicts the victim's lines.

## References

- Jaehyuk Lee, Fan Sang, Taesoo Kim. *Prime+Retouch: When Cache is Locked and
  Leaked.* arXiv:2402.15425 (2024) — <https://arxiv.org/abs/2402.15425>
- Wenjie Xiong, Jakub Szefer. *Leaking Information Through Cache LRU States.*
  (HPCA 2020 / arXiv 1905.08348) — <https://arxiv.org/abs/1905.08348>
