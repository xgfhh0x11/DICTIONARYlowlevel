# Execution Port Contention (PortSmash)

> Infer a co-resident SMT sibling's instruction mix by timing contention on shared execution ports — a port-contention timing channel that needs no memory and no shared cache.

## Mechanism

!!! note "Why it works"
    On an SMT/Hyper-Threading core, two logical threads share the core's
    **execution units**, reached through a fixed set of **issue ports**. Each
    micro-op must be dispatched to a port that can execute it; when both siblings
    need the **same port** in the same cycle, one is delayed.

    PortSmash turns that contention into a covert/side channel:

    - **Leak:** the attacker thread continuously issues instructions that bind to
      a **specific port** (e.g. a chain that only port 1 or port 5 can serve) and
      times how long a fixed batch takes. When the victim sibling also uses that
      port, the attacker's batch is **slower**; when the victim uses other ports,
      it is **faster**.
    - **Transmit/decode:** the per-batch latency trace is a time series of port
      pressure. Because secret-dependent control flow (e.g. branch in a
      modular-exponentiation / scalar-multiplication loop) executes different
      instruction mixes, the trace reveals the victim's secret-dependent path.

    Unlike cache attacks, the channel is at the **port** level — it works without
    any shared memory or shared cache line, only requiring co-residency on the
    same physical core via SMT.

## Walkthrough

The spy runs a tight port-bound loop and records per-iteration timing while the
victim (the SMT sibling) performs a secret-dependent operation:

```c
// Conceptual PortSmash spy: saturate one port, time the batch.
static inline uint64_t batch_latency(void) {
    uint64_t t0 = rdtscp();
    // Long dependency chain of ops that contend for a specific port,
    // e.g. repeated CRC32 / specific ALU ops mapping to one port:
    asm volatile(
        "mov $1024, %%ecx\n"
        "1:\n"
        "  crc32 %%rax, %%rax\n"   // illustrative port-bound op
        "  dec %%ecx\n"
        "  jnz 1b\n"
        ::: "rax","ecx","cc");
    return rdtscp() - t0;
}
// for(;;) record batch_latency(); -> high latency == victim used that port
```

The resulting latency time series is post-processed (alignment + classification)
to extract secret-dependent branches, e.g. recovering an ECDSA/TLS private key
from the victim's modular arithmetic.

??? example "Expected trace (conceptual)"
    ```text
    iteration latency (cycles):
    ...,  low,  low,  HIGH, HIGH,  low, HIGH, ...   <- HIGH == port contended
    pattern of HIGH/low aligns to victim's secret-dependent operation sequence
    ```

## Mitigation

- **Disable SMT/Hyper-Threading** (the standard workaround); CVSS-rated moderate.
- Constant-time crypto with a port-stable instruction mix independent of secrets.
- Scheduler isolation so untrusted code never shares a physical core with a victim.

## References

- [PortSmash / CVE-2018-5407 (Phoronix overview)](https://www.phoronix.com/news/PortSmash-CVE-2018-5407)
- [PortSmash side-channel information (Thomas-Krenn Wiki)](https://www.thomas-krenn.com/en/wiki/PortSmash_Side-Channel_Vulnerability_CVE-2018-5407_information)
