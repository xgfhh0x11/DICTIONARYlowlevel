# Membuster

> A physical, off-chip attack that snoops the unencrypted DRAM address bus to recover the memory-access trace of an SGX enclave, sidestepping on-chip page-fault and cache mitigations.

## Mechanism

MemBuster (Lee, Jung, Fang, Tsai, Popa; USENIX Security 2020) attacks the one
interface that SGX leaves in the clear: the **physical address bus** between the
CPU package and the DRAM DIMMs. SGX encrypts and integrity-protects enclave data
in DRAM, but the *addresses* of DRAM transactions travel across the bus in the
clear. An attacker with physical access places a probe (a passive bus interposer
/ DIMM-level snooper) on the channel and records the sequence of DRAM addresses
the victim touches. From this trace, secret-dependent memory access patterns
(table indices, branch targets, dictionary lookups) can be reconstructed.

!!! note "The invariant: the address bus is a confidentiality hole that no on-chip mitigation closes"
    On-chip side channels (page faults, cache timing) observe the victim
    *indirectly* and from *inside* the same trust boundary, so defenses such as
    disabling the controlled channel, oblivious execution, or cache partitioning
    can blind them. MemBuster observes the **real physical memory accesses**
    directly, outside the CPU. It is therefore *qualitatively different* and
    harder to thwart — you cannot patch away a wire. The one limitation it must
    overcome is that the CPU's cache hierarchy *absorbs* most accesses: **a DRAM
    request only appears on the bus when the access misses the last-level cache
    (LLC).** Everything MemBuster does is about making the *interesting* accesses
    become LLC misses without alerting the victim.

## Walkthrough

MemBuster is a hardware-plus-software pipeline. The high-level flow:

1. **Physical tap.** A bus snooper records the address (and command) lines of the
   DRAM channel while the victim enclave runs. The capture is a time-ordered list
   of *DRAM* addresses (rank/bank/row/column), not virtual or physical addresses.

2. **Address-translation reverse engineering.** To make sense of the trace the
   attacker reconstructs the mapping between virtual → physical → DRAM addresses
   (the memory controller's interleaving function). This lets observed DRAM
   coordinates be related back to data structures of the victim binary.

3. **Forcing the secret accesses onto the bus.** Because hits are invisible, the
   paper introduces three techniques to maximize useful LLC misses *with no
   detectable interference* to the victim:
   - **Critical page whitelisting** — restrict the effort to the pages that hold
     secret-dependent data, so noise from irrelevant accesses is reduced.
   - **Cache squeezing** — arrange for the secret-dependent accesses to miss the
     cache (by quietly evicting/pressuring exactly those lines) so each one emits
     a DRAM transaction, while keeping overall slowdown low enough to avoid
     detection.
   - **Oracle-based fuzzy matching** — a matching algorithm that maps the noisy,
     partial observed address trace back to the secret values, tolerating the
     gaps left by accesses that still hit in cache.

4. **Recovery.** The recovered access trace is correlated with the program's
   data-dependent access pattern to leak the secret.

??? example "Demonstrated targets and result"
    The authors evaluated MemBuster against two real applications running inside
    an Intel SGX enclave:

    - **Hunspell** — a spell checker; the dictionary words being looked up are the
      secret (recovering the input text).
    - **Memcached** — the key being accessed is the secret.

    Reported outcome: a **single, uninterrupted run** of the victim leaks most of
    the sensitive data with high accuracy — notable because, unlike single-stepping
    or controlled-channel attacks, MemBuster does not need to repeatedly interrupt
    or replay the victim, which is part of why it is stealthier and harder to detect.

## Detection

MemBuster is engineered for stealth: its three techniques exist precisely to
avoid the slowdown or fault storm that interrupt-driven enclave attacks (page
faults, single-stepping) produce, so software-level anomaly detectors that watch
for excessive AEXs or page faults will not see it. Detecting the *physical* tap
itself is a supply-chain / tamper-evidence problem (sealed chassis, intrusion
sensors) rather than something the victim software can observe.

## Mitigation

The strong defense is to remove the invariant: stop leaking addresses on the
bus. Approaches in this space include **Oblivious RAM (ORAM)** and oblivious /
data-independent memory access (so the observed address trace is independent of
secrets), and **address-bus / memory-bus encryption or scrambling** so the
snooped addresses are not meaningful. These are expensive, which is why the paper
stresses MemBuster is harder to mitigate than prior on-chip enclave attacks.

## References

- [An Off-Chip Attack on Hardware Enclaves via the Memory Bus — USENIX Security 2020 (Lee, Jung, Fang, Tsai, Popa)](https://www.usenix.org/conference/usenixsecurity20/presentation/lee-dayeol)
- [MemBuster paper preprint (arXiv:1912.01701)](https://arxiv.org/abs/1912.01701)
