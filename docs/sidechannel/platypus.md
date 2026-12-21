# PLATYPUS

> Software-based power side-channel attacks on x86 that abuse unprivileged Intel RAPL energy readings to distinguish data and instructions, recovering AES-NI keys, breaking KASLR, and leaking SGX secrets.

## Mechanism

Intel's **Running Average Power Limit (RAPL)** interface exposes energy/power counters intended for thermal management and power budgeting. On Linux, the **powercap** framework historically made these counters readable by *unprivileged* users. PLATYPUS (Lipp et al., IEEE S&P 2021) turns that telemetry into a power side channel — without any oscilloscope or physical access.

!!! note "Why it works"
    The energy a CPU spends executing an instruction depends on the *data* it processes: different operand values, and especially different **Hamming weights** of operands and memory loads, draw measurably different amounts of power. RAPL reports values directly correlated with that power consumption. RAPL is low-resolution (effectively ~20 kHz, internally a running average versus an oscilloscope's GHz sampling), so a single reading is uninformative — but with enough repetitions and statistical aggregation, the small per-instruction, Hamming-weight-dependent differences become distinguishable. That is the same physical leakage that classic differential power analysis exploits, now read purely in software.

## Walkthrough

On a vulnerable Linux system, the unprivileged RAPL energy counter is exposed through powercap sysfs:

```bash
# Intel RAPL energy counter (microjoules), historically world-readable
cat /sys/class/powercap/intel-rapl/intel-rapl:0/energy_uj
```

A measurement primitive samples this counter (or the underlying MSR) around a target operation and differences the energy:

```c
// Conceptual PLATYPUS measurement loop
uint64_t e0 = read_rapl_energy_uj();   // read /sys/.../energy_uj
victim_operation_with_secret();        // e.g., AES-NI round on a key byte
uint64_t e1 = read_rapl_energy_uj();
record(e1 - e0);                        // energy delta correlates with data
// aggregate thousands of samples, then correlate energy vs. key hypotheses
```

Demonstrated results from the paper:

- **AES-NI key recovery** from side-channel-resilient implementations, including keys inside **Intel SGX** enclaves (RSA keys were also extracted from SGX).
- **Breaking KASLR** by distinguishing intra-cacheline control flow via energy differences.
- **Inferring secret instruction streams** and building a timing-independent covert channel.

The attack works on Intel server, desktop, and laptop CPUs from the Sandy Bridge generation onward.

!!! warning
    Pre-patch, *no special privilege* was required on Linux — any local user reading `energy_uj` could mount the attack. Against SGX, even a privileged attacker (who can read the RAPL MSRs directly) could leak enclave secrets before the microcode fix.

## Detection

There is no robust runtime signature; the attack only *reads* a counter. Practically, monitor for unprivileged processes repeatedly polling `/sys/class/powercap/intel-rapl/.../energy_uj` or the RAPL MSRs at high frequency.

## Mitigation

Tracked as **CVE-2020-8694** (Linux) and **CVE-2020-8695** (SGX):

- **OS fix:** restrict RAPL/powercap energy interfaces so they are no longer unprivileged-readable (Linux limited `energy_uj` to root).
- **Microcode fix:** when SGX is enabled, Intel switches RAPL to a *model-based* (filtered) energy estimate so readings no longer distinguish operands/instructions, defeating the privileged-attacker variant.

## References

- [PLATYPUS: Software-based Power Side-Channel Attacks on x86 (Lipp et al., IEEE S&P 2021 — full paper PDF)](https://pure-oai.bham.ac.uk/ws/files/115385754/platypus.pdf)
- [PLATYPUS attack site](https://platypusattack.com/)
- [IEEE Xplore conference entry](https://ieeexplore.ieee.org/document/9519416/)
