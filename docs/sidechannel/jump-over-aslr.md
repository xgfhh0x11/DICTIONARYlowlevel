# Jump Over ASLR (BTB collision attack)

> Forcing collisions in the CPU's Branch Target Buffer to detect where a victim's branch instructions live, recovering enough address bits to defeat ASLR entropy.

## Mechanism
!!! note "Why it works"
    The Branch Target Buffer (BTB) caches mappings from branch instruction addresses to their predicted targets so the front end can speculate before a branch resolves. The BTB is indexed by a subset of the branch's virtual address bits, and that index function uses *fewer* bits than the full address — so two distinct branches whose indexing bits coincide *collide* on the same BTB entry and evict each other. An attacker who controls its own branches can scan for the index value that collides with a victim's branch: when it collides, the victim mispredicts (the attacker overwrote the entry) and runs measurably slower. Because the colliding index reveals the victim branch's low-order address bits, and because ASLR's randomization lives precisely in those bits, recovering them removes the randomization. The attack works across the security boundaries the BTB straddles — user-to-kernel (to break KASLR) and between processes sharing a core via SMT — without any shared memory.

## Walkthrough
The attacker maps the BTB index function, then probes for a victim branch.

1. **Characterize the BTB.** Determine how many address bits index the BTB and the eviction behavior, by creating two branches at addresses that differ only in chosen bits and checking when one evicts the other (detected by misprediction latency).

```c
// Conceptual: time a branch after a potential collision was created.
mfence();
t0 = rdtscp();
execute_branch();           // mispredicts if its BTB entry was clobbered
t1 = rdtscp();
record(t1 - t0);            // high latency => collision / misprediction
```

2. **Create collisions with the victim branch.** Place attacker branches at candidate addresses that, under the index function, map to the same BTB set as the kernel/victim branch. Trigger the victim (e.g. a syscall that runs a known branch), then re-execute the attacker branch.

```c
for (candidate = 0; candidate < SEARCH_SPACE; candidate++) {
    place_branch_at(candidate);
    trigger_victim();              // e.g. enter the kernel via a syscall
    if (branch_latency(candidate) > MISPREDICT_THRESHOLD)
        report_collision(candidate);  // candidate shares index bits with victim
}
```

3. **Recover address bits.** The colliding candidate's index bits equal the victim branch's index bits; combined across several branches this yields enough entropy to locate the randomized region.

??? example "Illustrative collision scan"
    ```
    candidate 0x0000  latency=42   no collision
    candidate 0x1000  latency=44   no collision
    candidate 0x7000  latency=190  COLLISION  <- victim branch index bits recovered
    candidate 0x8000  latency=43   no collision
    ```

!!! warning "Caveats"
    BTB indexing and tagging are microarchitecture-specific and often undocumented; the precise bits recovered and the residual brute-force space depend on the exact CPU. The attack recovers location of *branches*, so it targets code regions (text/library/kernel base), not arbitrary data layout.

## Detection
- The attack generates a tight loop of syscalls or context-crossing branch triggers paired with `rdtsc`/`rdtscp` timing; high-frequency timing of branch-dense code is an anomaly worth flagging.
- Hardware performance counters for branch mispredictions and BTB-related events can show structured, scanning patterns rather than workload-natural distributions.

## Mitigation
- **Stronger / more entropy in randomization** of the targeted region helps only marginally because the BTB exposes specific bits; combine with finer-grained ASLR.
- **Isolate BTB state across domains**: flush or partition the BTB on privilege transitions and context switches so collisions cannot cross a boundary. (Later CPUs added BTB/branch-predictor flush controls — e.g. IBPB-class barriers — partly motivated by this class of attack.)
- **Randomize the BTB index function** per process so an attacker cannot predict which addresses collide.
- Disable SMT or avoid co-scheduling untrusted threads to remove the same-core sharing the attack exploits.

## References
- [Evtyushkin, Ponomarev, Abu-Ghazaleh — "Jump Over ASLR: Attacking Branch Predictors to Bypass ASLR" (MICRO 2016)](https://www.cs.binghamton.edu/~dima/micro16.pdf)
- See also [BTB collision](../arch/btb-collision.md), [branch target buffer poisoning](../arch/branch-target-buffer-poisoning.md), and [Spectre](spectre.md).
