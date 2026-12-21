# Meltdown-US (CVE-2017-5754)
> The original Meltdown ("Rogue Data Cache Load", Variant 3): transient out-of-order execution reads kernel memory from userspace by exploiting deferred User/Supervisor permission checks, leaking via a cache covert channel.

## Mechanism

!!! note "The invariant that is broken"
    A userspace (CPL 3) load of a kernel-mapped (User/Supervisor = supervisor) address must fault and return nothing. Meltdown-US breaks this because, on affected out-of-order CPUs, the permission (U/S) check and the data forwarding happen out of order: the load is **transiently** satisfied from the cache/memory hierarchy and the secret byte is forwarded to dependent instructions *before* the page-fault from the failed permission check retires. The fault eventually squashes the architectural result, but the transient instructions have already altered microarchitectural state (a cache line), which a side channel then reads out. The boundary crossed is the fundamental user/kernel memory isolation — effectively every Intel out-of-order core since ~1995, plus some IBM POWER and Arm cores.

## Walkthrough

High-level, drawn from the public Meltdown paper (meltdownattack.com) and Intel INTEL-SA-00088:

1. **Transient secret load.** A load of an inaccessible kernel address executes transiently; the returned byte is used before the fault is delivered.
2. **Encode into cache.** The secret byte indexes a large probe array (one cache line per possible value), pulling exactly one line into cache.

    ??? example "Conceptual transient sequence (fragment only)"
        ```text
        transient: secret = *(kernel_addr)        ; rolled back by fault
        transient: access probe[secret * 4096]    ; leaves a cache trace
        ```
        Only the logical shape is shown — no working PoC, addresses, or fault-handling glue.

3. **Suppress / handle the fault.** The faulting access is wrapped so execution can continue — e.g. fault suppression via transactional memory, signal handling, or pairing with branch misprediction.
4. **Recover via [Flush+Reload](flush-reload.md).** The attacker times accesses across the probe array; the one fast (cached) line reveals the secret byte. Iterating dumps arbitrary kernel (and thus physical) memory.

!!! warning
    Meltdown reads data that is *architecturally cached/mapped but permission-protected*. It differs from Spectre, which mistrains the CPU's predictors to make a victim leak its own data — see [Spectre](spectre.md).

## Detection

- **Side-channel signatures.** High-frequency, structured cache probing (flush/reload sweeps over a page-stride array) immediately after faulting loads is the core observable.
- **Fault-rate anomalies.** A process generating many handled segmentation faults or using TSX abort patterns in a tight loop is suspicious.
- **Performance counters.** Elevated cache-miss / `mem_load` patterns correlated with fault delivery can flag exploitation attempts on monitored hosts.
- **EDR/behavioral.** Userspace code repeatedly touching kernel address ranges and catching the resulting faults is anomalous.

## Mitigation

- **KPTI / KAISER.** Kernel Page Table Isolation unmaps most kernel pages while userspace runs, so the secret is not mapped to be transiently loaded; this is the primary OS fix (Linux KPTI, Windows, macOS equivalents).
- **PCID.** Process-Context Identifiers reduce the TLB-flush performance cost that page-table isolation otherwise imposes.
- **Hardware/firmware.** Newer CPUs fix Meltdown-US in silicon; apply microcode and OS updates (INTEL-SA-00088).
- **Related variants.** The same deferred-check pattern underlies relatives such as [Foreshadow / L1 Terminal Fault](foreshadow-l1-terminal-fault.md) and the kernel-memory read primitive in [meltdown-kernel-memory-read](meltdown-kernel-memory-read.md).

## References

- [Meltdown and Spectre official site (meltdownattack.com)](https://meltdownattack.com/)
- [Intel: Rogue Data Cache Load / CVE-2017-5754 / INTEL-SA-00088](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/rogue-data-cache-load.html)
- [WikiChip: CVE-2017-5754 (Meltdown, Variant 3)](https://en.wikichip.org/wiki/cve/cve-2017-5754)
