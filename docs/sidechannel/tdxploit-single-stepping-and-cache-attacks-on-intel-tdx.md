# TDXploit: Single-Stepping and Cache Attacks on Intel TDX

> Revives reliable single-stepping of Intel TDX guests despite Intel's improved mitigation, and shows `clflush` still works on TD guest physical memory, enabling shared-memory-free Flush+Flush cache attacks.

## Mechanism

!!! note "Bug class / invariant"
    Intel TDX's improved single-stepping mitigation (TDX module 1.5.06) was
    meant to stop attackers from advancing a trust domain one instruction at a
    time. TDXploit exploits a fundamental flaw in that mitigation to single-step
    with >99.99% accuracy (about one step per 3.7 ms), breaking the invariant
    that the host cannot precisely control TD progress. Separately, the
    confidentiality model assumes the host cannot mount fine-grained cache
    attacks against TD memory without shared memory. TDXploit shows that
    `clflush` **bypasses TDX's defenses against the TD's guest-physical memory**:
    the host can flush arbitrary TD memory lines, enabling a Flush+Flush timing
    attack that needs *no shared memory* and can target any TD address — a
    capability ordinary Flush+Flush attacks lack.

## Walkthrough

High-level, from the USENIX Security 2025 paper (disclosed):

1. Defeat the improved single-step mitigation to interrupt the TD precisely,
   restoring an SGX-Step-style instruction-granular primitive.
2. Use `clflush` against TD guest-physical addresses to evict chosen lines.
3. Time the flush (Flush+Flush) to learn whether the TD subsequently accessed
   the line — a secret-dependent access oracle without shared memory.
4. Demonstrated: full AES T-table key recovery in ~8,986 traces, and TOTP
   secret recovery in a single trace.

??? example "Why this Flush+Flush is unusual"
    Classic Flush+Flush requires a memory page shared between attacker and
    victim. Here `clflush` reaching TD memory removes that requirement, so any
    TD line becomes a probe target.

## Detection

- The adversary is the host/VMM, so guest-side detection is impractical; rely
  on TCB attestation of the TDX module version.
- Operators may observe abnormal interrupt-injection cadence and high `clflush`
  / cache-eviction activity directed at TD memory from the VMM.

## Mitigation

- Apply Intel's updated TDX module / microcode addressing the single-stepping
  flaw and the `clflush`-on-TD-memory behavior; confirm via remote attestation.
- Inside the TD, use data-oblivious, constant-time crypto (e.g. bit-sliced AES
  rather than T-tables) so a flush-based access oracle yields no secret.
- Prefer hardened TEE crypto libraries that assume a single-stepping,
  cache-observing host.

## References

- [TDXploit (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/rauscher)
- [TDXploit paper PDF](https://www.usenix.org/system/files/usenixsecurity25-rauscher.pdf)
