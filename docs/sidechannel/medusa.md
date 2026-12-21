# Medusa

> An MDS/ZombieLoad subvariant, synthesized by the Transynther fuzzer, that leaks data from *implicit write-combining* (WC) memory operations (e.g. `rep mov`, `rep stos`, AVX2) as they pass through the Intel line-fill buffer.

## Mechanism

!!! note "Why it works"
    Medusa is a directed subset of Microarchitectural Data Sampling (MDS).
    Like ZombieLoad and RIDL, it abuses the fact that an aborted (faulting or
    microcode-assisted) load *"simply consumes any data which can be fetched
    first, and provides them to dependent operations"* — before the architectural
    fault retires and squashes the transient instructions.

    The distinguishing invariant is the **source** of the leaked bytes. To merge
    multiple stores to the same cache line into one bus request, the CPU uses
    **write combining (WC)**, which on Intel *"is part of the fill buffer"*
    (confirmed by Intel during disclosure). Some instructions use WC
    *implicitly*, independent of the page memory type — notably the fast-string
    operations `rep mov` / `rep stos` and wide AVX2 loads. These transfers use
    the upper half of the 32-byte common data bus that ordinary 8-byte loads and
    128-bit AVX loads never touch.

    Medusa opens a transient window with a faulting load and forwards whatever is
    in the WC portion of the fill buffer, then encodes it through a
    [Flush+Reload](flush-reload.md) covert channel. Because it *"specifically
    targets data transfers caused by WC"* rather than arbitrary fill-buffer
    contents (as ZombieLoad/RIDL do), Medusa lets an attacker *pinpoint*
    vulnerable victims — e.g. a kernel `copy_to_user` / `memcpy` that compiles to
    `rep mov`.

The paper identifies three variants (all found by the **Transynther** fuzzing
tool, which mutates Meltdown building blocks and classifies leakage with
performance counters):

- **Variant I — Cache Indexing.** A faulting load *within a single cache line*,
  where the cache-line offset selects which WC bytes leak. Highest leakage for
  offsets 16–31 (the upper half of the common data bus, used only by AVX2/WC).
- **Variant II — Unaligned Store-to-Load Forwarding.** An unaligned
  store-to-load-forwarding condition on a faulting/assisting load; leaks WC-buffer
  bytes and works *across* hyperthreads (unlike MSBDS/Fallout).
- **Variant III — Shadow REP MOV.** A `rep mov` of a dummy byte to a faulting
  (e.g. non-canonical) address followed by a dependent load that leaks data from
  a stale or concurrent `rep mov`; entirely address-agnostic.

## Walkthrough

Medusa repeatedly forwards WC-buffer bytes into a Flush+Reload oracle. The
sender (victim) must move data wider than 128 bits via `rep mov`/`rep stos`/AVX2.

```c
// Conceptual Medusa Variant I encode/decode (transient; needs vulnerable Intel CPU).
// Real PoC + Transynther: https://github.com/vernamlab/Medusa
flush(probe);                         // clear covert-channel array (256 lines)
if (xbegin() == _XBEGIN_STARTED) {    // TSX (or signal handler) for fault suppression
    char v = *fault_addr_in_line;     // faulting load INSIDE one cache line;
                                      // offset 16..31 indexes the WC half of the bus
    (void)probe[v * 4096];            // encode leaked WC byte into cache state
    xend();
}
// decode: time each probe[i*4096]; the fast line index == leaked byte
```

??? example "Reported leakage rates (colluding victim, from the paper)"
    ```text
    Tested CPUs: i7-7700 (Kaby Lake), i7-8650U (Kaby Lake R), i9-9900K (Coffee Lake)
    Variant I   (Cache Indexing):          ~0.19 kB/s,  FP rate 47.7%
    Variant II  (Unaligned STLF):          ~36.23 kB/s, FP rate 0.559%
    Variant III (Shadow REP MOV):          ~0.13 kB/s,  FP rate 3.91%
    Cross-VM covert channel (Variant III): ~14.3 B/s, error-free
    ```
    In a case study the authors recover full RSA keys leaked during the base64
    decoding stage of an RSA signing operation, using leakage templates plus
    lattice-based cryptanalysis.

!!! warning
    Several Medusa proofs-of-concept rely on TSX Asynchronous Abort (TAA,
    CVE-2019-11135) for fault suppression. Medusa only leaks data wider than
    128 bits, so it targets exactly one victim type (`rep mov`/`rep stos`/AVX2)
    — an advantage for precision, a limitation for generality.

## Detection

Medusa, like other MDS attacks, leaves little victim-observable trace. Host-side
heuristics overlap with ZombieLoad: tight Flush+Reload timing loops combined with
high TSX-abort rates, and abnormal use of microcode-assist / fault-suppression
gadgets.

## Mitigation

Per the paper, Medusa is a variant of ZombieLoad, so the same countermeasures
apply:

- **Buffer overwrite (`VERW` / `MD_CLEAR` microcode).** Intel's microcode
  retrofits `VERW` to clear the store buffer, fill buffer, and load ports on
  privilege-level switches. The authors note this alone does not stop all
  ZombieLoad/Medusa variants — the L1 data cache must also be flushed.
- **Disable SMT (hyperthreading).** Medusa *"cannot be prevented if
  hyperthreading is enabled"*; only disabling SMT fully blocks the
  cross-hyperthread leak (absent OS group scheduling).
- **Disable TSX** (e.g. `MSR_TSX_FORCE_ABORT`) so MDS-resistant CPUs cannot use
  TSX-assist–driven fault suppression.

## References

- [Medusa: Microarchitectural Data Leakage via Automated Attack Synthesis (USENIX Security 2020)](https://www.usenix.org/system/files/sec20-moghimi-medusa.pdf)
- [USENIX presentation page](https://www.usenix.org/conference/usenixsecurity20/presentation/moghimi-medusa)
- [Transynther tool and Medusa attack code](https://github.com/vernamlab/Medusa)
