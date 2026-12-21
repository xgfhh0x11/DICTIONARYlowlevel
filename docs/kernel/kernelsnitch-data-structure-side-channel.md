# KernelSnitch data-structure side-channel

> Time syscalls that walk variable-length kernel containers (hash-table bucket chains, red-black trees); the access latency reveals occupancy, leaking a covert channel, kernel heap pointers, and cross-process activity — all from an unprivileged, hardware-agnostic attacker.

## Mechanism

Kernel container data structures are *variable in size*. A hash table degrades to per-bucket linked-list (chain) walks; a tree's lookup depth grows with the number of elements. The time to insert into, look up in, or remove from such a structure therefore depends on how many elements currently occupy the relevant bucket/subtree — the *occupancy*. That occupancy is partly controlled by, and observable to, an unprivileged user through ordinary syscalls.

!!! note
    The invariant KernelSnitch (Maar, Juffinger, Steinbauer, Gruss, Mangard — NDSS 2025) exploits is purely **algorithmic**, not microarchitectural: a longer bucket chain or deeper tree simply executes more instructions. This makes it hardware-agnostic — it does not need a specific CPU bug, cache attack, or shared memory. Two object placements are distinguishable whenever they hash to the same bucket (a collision lengthens the chain) versus different buckets. Because the kernel indexes some of these hash tables using a **kernel heap pointer** (e.g. the futex table is keyed partly on the address of the backing `mm_struct`/inode), the *index a value lands at* is a function of secret pointer bits. Observing which user-chosen keys collide with a target therefore reconstructs those pointer bits — a timing oracle over the hash function.

Concretely the paper attacks: the **futex hash table** (`sys_futex` wait/wake), the **POSIX timer** hash table, the IPC `ipc_ids.key_ht` hash table, the IPC radix tree, and the `hrtimer` red-black tree.

## Walkthrough

The reference artifacts (isec-tugraz/KernelSnitch) were evaluated on Ubuntu 22.04, kernels v5.15 and v6.8. The futex covert channel and pointer leak are the headline PoCs.

1. **Amplify occupancy.** Append many waiters to a single futex bucket so the chain is long enough to time. The paper reports that pushing **64+ queues into one bucket** yields a measurable **~8.2 µs** gap between a probe that traverses the loaded bucket and one that does not:

```c
// pin many FUTEX_WAIT waiters onto addresses that hash to the SAME bucket
for (int i = 0; i < 64; i++)
    // each thread blocks in sys_futex(FUTEX_WAIT) -> one queue appended to the bucket
    spawn_waiter(addr_in_target_bucket[i]);
```

2. **Time a probe syscall.** A `FUTEX_WAKE` (or a wait that walks the chain) takes longer when the bucket is loaded. Measure with a fine clock:

```c
unsigned long t0 = rdtscp();
syscall(SYS_futex, probe_addr, FUTEX_WAKE, 1, NULL, NULL, 0);
unsigned long dt = rdtscp() - t0;        // long chain -> dt is ~8.2us higher
```

3. **Leak a heap pointer (two stages).**
   - *Collision detection*: find user-chosen futex keys that hash into the **same bucket** as the target — detected purely by the timing increase when both are present.
   - *Address enumeration*: the bucket index is computed from the secret kernel address; enumerate candidate kernel addresses, predict which bucket each would index to, and keep the one whose predicted collisions match the observed ones. This recovers the indexing pointer **byte-accurately in < 65 s**.

??? example "Reported case-study results (NDSS 2025)"
    - Covert channel: **580 kbit/s** over the futex hash table; 528 kbit/s over `ipc_ids.key_ht`; ~35 kbit/s over the hrtimer red-black tree; error rates < 2.8% with adaptive thresholding.
    - Kernel heap pointer leak: byte-accurate, **< 65 s**.
    - Website fingerprinting: monitoring futex-table occupancy during Firefox page loads, a CNN over ~300-dimensional timing vectors reached **F1 > 89%** (≈89.5%, 93.2% precision) on the Ahrefs Top 100.

!!! warning
    The signal is tiny relative to whole-syscall runtime, so naive single-shot timing fails. The attack relies on amplification — either *structure-based* (inflate the target bucket/subtree with extra elements so the per-walk cost dominates) or *cache-based* (evict the chain from the LLC so each node walk pays a miss, reported to magnify the delta substantially). Without amplification the per-element delta is sub-microsecond and lost in syscall noise.

## Detection

- Anomalous occupancy: a process appending dozens-to-hundreds of futex waiters / POSIX timers / IPC keys to provoke long chains is statistically unusual and observable via kernel accounting.
- High-frequency `futex`/`timer_create` syscall loops paired with tight timing (`rdtscp`) are a behavioural signature.

## Mitigation

The authors propose, and note as incomplete:

- **Watermark-based execution padding** — pad syscall execution to a fixed cost regardless of chain length, removing the occupancy signal (at a performance cost).
- **Structure partitioning / namespace isolation** — partition hash tables per namespace/user so an attacker cannot share buckets with a victim, breaking the collision oracle.

The paper is explicit that none of these eliminate the leakage completely; this is an algorithmic property of variable-size containers, not a patchable bug.

## References

- [KernelSnitch: Side-Channel Attacks on Kernel Data Structures — NDSS 2025 paper page (abstract, results)](https://www.ndss-symposium.org/ndss-paper/kernelsnitch-side-channel-attacks-on-kernel-data-structures/)
- [isec-tugraz/KernelSnitch — reference artifacts (targeted structures, tested kernels v5.15/v6.8)](https://github.com/isec-tugraz/KernelSnitch)
- [KernelSnitch — A New Side-Channel Attack Targeting Data Structures (Cyber Security News) — futex/POSIX-timer/IPC structures, 8.2µs gap, two-stage leak, mitigations](https://cybersecuritynews.com/a-new-side-channel-attack-targeting-data-structures/)
