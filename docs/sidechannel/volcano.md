# Volcano (mesh interconnect attack)

> A stateless cache side-channel that leaks a victim's memory-access pattern by measuring traffic contention on the CPU mesh interconnect, without relying on any stateful microarchitectural change in the victim.

## Mechanism

!!! note "The invariant"
    On mesh-topology server CPUs, cache lines do not travel point-to-point: every transfer between a core tile and an LLC slice (or memory controller) is routed across a shared 2-D **mesh interconnect**. The links of that mesh are a finite, shared resource, and they are *not* partitioned by any security boundary — spatial partitioning of caches (e.g. way/set isolation) and temporal partitioning (flushing between context switches) do nothing to segregate interconnect *traffic*. Volcano exploits this: an attacker on one tile generates its own mesh traffic and times how long its own transactions take. When a victim on another tile performs memory accesses, its packets compete for the same mesh links, and the attacker's transactions slow down. Because the leak is carried by *contention on a shared bus* rather than by a persistent state change (an evicted line, a primed set), Volcano is **stateless**: it survives both spatial and temporal isolation, the very defenses that defeat classic [Prime+Probe](prime-probe.md) and [Flush+Reload](flush-reload.md). The attacker recovers a *delay sequence* whose shape correlates with the victim's access pattern over time.

## Walkthrough

This is a conceptual reconstruction of the published methodology (Wan, Bi, Zhou, Li, 2021). It does not provide a turnkey exploit.

1. **Establish co-residency on a mesh CPU.** Attacker and victim run on different tiles of the same mesh-interconnect processor. No shared cache region or shared memory is required.

2. **Generate competing interconnect traffic.** The attacker issues a stream of memory transactions that must traverse mesh links shared with the victim's traffic path, then times each transaction.

   ```c
   /* conceptual: repeatedly time a transaction that crosses shared mesh links */
   for (i = 0; i < N; i++) {
       t0 = rdtscp();
       touch_remote_line(probe_addr);   /* routed across the mesh */
       delays[i] = rdtscp() - t0;        /* contention-sensitive latency */
   }
   ```

3. **Record a delay sequence.** The series `delays[]` forms a time-domain trace; spikes coincide with victim mesh activity.

4. **Correlate with the victim's secret-dependent control flow.** In the paper's case study, the authors collected delay sequences during a victim RSA operation and showed the **private key can be partially recovered** from the memory-access pattern leaked by the contention trace.

!!! warning
    Because the channel is contention-based and stateless, mitigations that rely on isolating or flushing cache state are ineffective. Defenses must target the interconnect itself (traffic shaping, partitioning) or the victim's data-dependent memory behavior (constant-time code).

??? example "Expected behavior"
    ```
    delay sequence (attacker tile):
      idle baseline ......~low latency
      victim active ......~elevated latency (mesh contention)
    -> trace shape tracks victim memory-access pattern over time
    -> analysis of an RSA victim partially recovers the private key
    ```

## Detection

Contention attacks are difficult to detect from software: the attacker only times its own legitimate-looking memory accesses. Anomalous, sustained high-rate probing from a co-resident tenant is a weak heuristic signal.

## Mitigation

- Constant-time / data-oblivious cryptographic implementations remove the secret-dependent access pattern the channel observes.
- Interconnect-level traffic partitioning or shaping addresses the root contention channel.
- Conceptually related ring-interconnect contention work: [lord-of-the-ring](lord-of-the-ring.md); other interconnect-class leakage: [crosstalk](crosstalk.md).

## References

- [Volcano: Stateless Cache Side-channel Attack by Exploiting Mesh Interconnect (arXiv:2103.04533)](https://arxiv.org/abs/2103.04533)
- [Volcano — full paper PDF (arXiv)](https://arxiv.org/pdf/2103.04533)
