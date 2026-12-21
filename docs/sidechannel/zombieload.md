# ZombieLoad (fill buffer data sampling)

> A Meltdown-type MDS attack that transiently samples stale values out of the CPU's Line Fill Buffer and exfiltrates them through a Flush+Reload covert channel, leaking data across processes, kernel, VMs, and SMT siblings (CVE-2018-12130 / CVE-2019-11091).

## Mechanism

!!! note
    The Line Fill Buffer (LFB) is a small per-core structure that holds data
    in flight between the L1D cache and the rest of the memory hierarchy
    (cache fills, non-temporal/uncacheable accesses, etc.). It is shared by
    both logical threads of an SMT core. When a load faults or needs a
    **microcode assist** (e.g. it touches uncacheable memory, crosses a page
    boundary, or hits an assist condition), the core may transiently forward a
    *stale* value already sitting in the LFB to the dependent micro-ops before
    the fault is architecturally raised and the pipeline is squashed. That
    forwarded value belongs to whatever last used the buffer — possibly another
    process, the kernel, a co-resident VM, or the sibling hyperthread.

Unlike Meltdown, ZombieLoad does **not** read a chosen address: it samples
*whatever happens to be in flight*. The attacker cannot pick the victim address
directly; instead they run the leak in a loop and filter the captured stream for
secret-looking bytes (domain-aware reconstruction). Because the value is only
available during the brief transient window, it must be encoded into
microarchitectural state that survives the squash — the canonical choice is a
cache-line index, recovered afterwards with [Flush+Reload](flush-reload.md).

ZombieLoad is one member of the **Microarchitectural Data Sampling (MDS)**
family: MFBDS/LFB sampling (this technique), plus
[MLPDS load-port sampling](microarchitectural-load-port-data-sampling.md) and
[MSBDS store-buffer sampling](microarchitectural-store-buffer-data-sampling.md).
The CVE assigned to fill-buffer sampling is **CVE-2018-12130**, and the
uncacheable-memory variant (MDSUM) is **CVE-2019-11091**.

## Walkthrough

!!! warning
    For authorized research only. The sequence below is the public, patched
    primitive published with the original disclosure; it is illustrative, not a
    weaponized end-to-end exploit.

The leak is a transmit/receive pair around a faulting load. A 256-entry
Flush+Reload array (`oracle`, one cache line per possible byte value) is the
receiver:

```c
// Receiver array: 256 cache lines, one per leaked byte value
uint8_t oracle[256 * 4096];

// Transmit gadget: a faulting/assisting load forwards a stale LFB byte,
// which indexes the oracle inside the transient window.
void leak(void *faulting_ptr) {
    asm volatile(
        "movzbl (%0), %%eax\n"   // faulting load: forwards STALE LFB byte
        "shl $12, %%eax\n"       // value * 4096 -> distinct cache line
        "movzbl oracle(%%eax), %%eax\n" // encode byte into cache state
        :: "r"(faulting_ptr) : "rax");
}
```

The fault is suppressed or made cheap (TSX transaction, signal handler, or
speculative wrapping). After the squash, the receiver times each line:

```c
for (int v = 0; v < 256; v++) {
    unsigned t = time_load(&oracle[v * 4096]);   // rdtscp + flush
    if (t < CACHE_HIT_THRESHOLD)                 // ~ <150 cycles
        recovered = v;                           // this byte was in flight
}
```

??? example "Expected behavior"
    On a vulnerable pre-2019 Intel core with hyperthreading enabled, running the
    gadget in a tight loop produces a noisy stream of bytes that the attacker
    never wrote — fragments of data being processed by the kernel or the SMT
    sibling. With domain-aware filtering the original work recovered live data
    such as URLs being visited, AES keys, and `/etc/shadow` hashes. On a fully
    mitigated core (microcode `MD_CLEAR` plus `VERW` on context switch, with SMT
    handled) the oracle reads back as noise with no consistent leaked value.

## Detection

The primitive raises no architectural fault visible to the victim and leaves no
log trace; the load is squashed. Realistic signals are environmental: a process
pinned to a core executing high-rate faulting/assisting loads with a
Flush+Reload timing loop (many `clflush` + `rdtscp` pairs), and microcode/OS
attestation of whether `MD_CLEAR` mitigation is active.

## Mitigation

- **Microcode + `VERW`/`MD_CLEAR`:** updated microcode repurposes the `VERW`
  instruction so it overwrites the LFB, store buffer, and load ports; the OS
  issues `VERW` on every privilege transition / context switch. See
  [MDS buffer clear (VERW)](../mitigation/mds-buffer-clear.md).
- **Disable SMT/hyperthreading:** the LFB is shared between siblings, so
  cross-thread leakage requires SMT; buffer-clear alone does not cover the
  concurrently-running sibling.
- Group-scheduling / core scheduling so mutually distrusting threads never share
  a physical core.

## References

- [ZombieLoad: Cross-Privilege-Boundary Data Sampling (Schwarz et al.) — zombieloadattack.com](https://zombieloadattack.com/)
- [RIDL / MDS family overview — mdsattacks.com](https://mdsattacks.com/)
- [Microarchitectural Data Sampling — Wikipedia](https://en.wikipedia.org/wiki/Microarchitectural_Data_Sampling)
- [Red Hat: MDS (CVE-2018-12130, CVE-2018-12126, CVE-2018-12127, CVE-2019-11091)](https://access.redhat.com/security/vulnerabilities/mds)
