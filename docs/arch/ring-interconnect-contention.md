# Ring Interconnect Contention (Lord of the Ring(s))

> Measuring delays on the CPU's on-die ring interconnect to leak another core's memory activity, because the ring prioritizes in-flight traffic over newly injected traffic.

## Mechanism

!!! note
    On many Intel client CPUs, cores, LLC slices, and the system agent communicate
    over an on-die **ring interconnect**. The leak rests on one reverse-engineered
    invariant: **the ring prioritizes in-flight traffic over newly injected
    traffic**. So when an attacker's loads must be injected onto a ring segment
    that already carries a victim's in-flight traffic, the attacker's loads are
    delayed and their mean load latency rises. Because a core injects ring traffic
    only on a private-cache miss, the attacker observes coarse-grained events, but
    the timing of those delays leaks the victim's memory-access behaviour — with
    no shared memory required.

The ring has two independent lanes, each with four physical sub-rings (request,
acknowledge, snoop, data) serving interleaved subsets of agents. Contention
requires the sender and receiver target agents to fall in the same cluster on the
relevant ring and to share segments along the shortest path.

## Walkthrough

The receiver builds a "monitoring set" of LLC lines mapped to a chosen slice/set,
then repeatedly times loads that miss the private caches but hit the LLC (so they
must traverse the ring), using pointer chasing to serialize them:

```c
// monitoring set: WLLC lines congruent in a chosen LLC slice/set (WLLC=16 on Skylake)
// pointer-chased so loads are serialized and each misses L1/L2 but hits LLC
t0 = rdtsc();
for (int i = 0; i < 4; i++)        // time 4 sequential loads to amplify
    p = *(void **)p;               // pointer chase across two LLC sets
t1 = rdtsc();
record(t1 - t0);                   // higher delta => ring contention from victim
```

A sender "bombards" the ring with `2 x WLLC` lines (to target an LLC slice) or
`N > 2 x WLLC` lines (to reach the system agent / DRAM).

??? example "Reported capacity"
    - Cross-core covert channel up to 4.14 Mbps (518 KBps) from a single thread,
      no shared memory; system-agent variant ~3.35 Mbps (418 KBps).
    - CPUs: Core i7-9700 (Coffee Lake) and i7-6700K (Skylake).
    - Core clusters A = {0,3,4,7}, B = {1,2,5,6}; Skylake WLLC=16, WL2=4.

## Mitigation

Hardware partitioning of interconnect bandwidth, or scheduling that avoids
co-locating sensitive and untrusted threads on contending ring segments, reduces
the channel. The attack needs no shared memory and survives many cache-only
defenses, so it must be addressed at the interconnect level.

## References

- [Lord of the Ring(s): Side Channel Attacks on the CPU On-Chip Ring Interconnect Are Practical (USENIX Security 2021, arXiv:2103.03443)](https://arxiv.org/abs/2103.03443)
- [Lord of the Ring(s) (USENIX presentation page)](https://www.usenix.org/conference/usenixsecurity21/presentation/paccagnella)
