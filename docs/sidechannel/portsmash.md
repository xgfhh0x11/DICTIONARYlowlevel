# PortSmash (CVE-2018-5407)

> A simultaneous-multithreading (SMT) port-contention timing channel: a spy thread sharing a physical core with a victim measures execution-port pressure to recover an OpenSSL ECDSA private key.

## Mechanism

On SMT/Hyper-Threading cores, two logical processors share the physical core's execution back-end, including the small set of **execution ports** that dispatch micro-ops to functional units (ALUs, branch unit, etc.). When both threads want to issue micro-ops to the *same* port in the same cycle, one is delayed. That delay is observable as a timing variation by the contending thread.

!!! note
    The crossed boundary is **logical-core isolation under SMT**. Software assumes co-located threads are isolated, but the *port allocation pattern* of one thread leaks through contention to its sibling. Because instruction selection depends on secret-dependent control flow (e.g., a branch in a scalar-multiplication ladder that runs different instruction mixes for a `0` vs `1` key bit), the victim's secret modulates which ports are busy — and the spy reads that modulation as a per-time-slice timing trace. The invariant "a co-resident thread cannot infer my instruction stream" fails.

## Walkthrough

High-level reproduction following the public PortSmash release and IACR ePrint manuscript:

1. **Co-locate.** Pin a spy thread to the same physical core as the victim (the sibling logical CPU). On a multi-tenant host this can arise from scheduling.
2. **Generate port pressure.** The spy repeatedly issues a tight loop of micro-ops biased toward a specific execution port and times each batch.

    ```text
    loop:
      issue N ops targeting port p      # e.g. a chain of same-port uops
      t = measure_cycles()              # rdtsc / timestamp delta
      record(t)                         # one sample of the contention trace
    ```

3. **Capture a trace.** While the victim performs an ECDSA (P-384) signature, the spy collects a time series of these latencies — a low-noise contention waveform that mirrors the victim's port usage over time.
4. **Recover the nonce/key.** Secret-dependent branches in the scalar-multiplication produce a distinguishable contention pattern per processed bit. Signal-processing + lattice techniques over many signatures reconstruct nonce bits and ultimately the private key.

??? example "Why this is "port contention," not cache"
    Unlike FLUSH+RELOAD or PRIME+PROBE, PortSmash does not touch shared cache state at all — it observes back-end *execution-unit* contention. That makes cache-partitioning defenses ineffective against it.

## Detection

- **Sibling-thread timing loops.** A thread executing tight, port-saturating loops with high-resolution timing (`rdtsc`) on a sibling logical CPU of a crypto workload is anomalous; performance-counter monitoring of port-pressure / uop-dispatch events can flag it.
- **Co-scheduling anomalies.** Unexpected long-lived co-residency of an untrusted thread with a security-sensitive process on the same physical core.
- **High IPC/contention counters** from a thread doing no useful work is a heuristic indicator.

## Mitigation

- **Disable SMT/Hyper-Threading** for security-sensitive or multi-tenant workloads — the most robust defense, since it removes the shared back-end.
- **Single-tenant core / sibling-scheduling policies.** Ensure no untrusted thread shares a physical core with sensitive code (core scheduling, cgroup/affinity isolation).
- **Constant-time, secret-independent crypto.** OpenSSL hardened the affected ECDSA scalar-multiplication so that instruction selection no longer depends on secret bits, removing the leaking signal at the source.
- **Keep crypto libraries updated** to versions incorporating the constant-time fixes prompted by this disclosure.

## References

- [PortSmash repository (bbbrumley/portsmash)](https://github.com/bbbrumley/portsmash)
- [IACR ePrint 2018/1060 — Port Contention for Fun and Profit](https://eprint.iacr.org/2018/1060)
- [NVD — CVE-2018-5407](https://nvd.nist.gov/vuln/detail/CVE-2018-5407)
