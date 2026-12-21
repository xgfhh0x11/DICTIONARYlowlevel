# SysBumps (speculative syscall KASLR break, Apple Silicon)

> The first KASLR break on macOS for Apple Silicon (CCS 2024): speculatively execute a syscall's Spectre gadget to touch a chosen kernel address, then read the TLB with Prime+Probe to tell mapped from unmapped — derandomizing the kernel.

## Mechanism

!!! note "Why it works"
    macOS kernel address-space layout randomization
    ([KASLR](kernel-address-space-layout-randomization.md)) hides the kernel
    base by a random slide; a successful break needs an oracle that says whether
    a guessed kernel virtual address is *mapped*. SysBumps builds that oracle on
    Apple Silicon (M-series) from two ingredients: (1) a Spectre-type gadget
    reachable inside a *system call* — by mistraining its branch predictor, the
    attacker drives transient (speculative) execution that dereferences an
    *attacker-chosen kernel address*; and (2) the data TLB, which is shared and
    fills as a side effect of that transient translation. A valid (mapped)
    kernel address leaves a translation in the TLB; an invalid one does not. The
    attacker then probes the TLB and reads the difference as latency.

The KASLR invariant — "an attacker can't distinguish mapped kernel pages from
unmapped ones" — is broken because the *speculative* path through a syscall
performs the translation, and the TLB state survives the squash long enough to
be measured. KPTI-style page-table isolation does not help: the effect is in the
microarchitectural TLB, not in an architectural read.

## Walkthrough

The attack proceeds (per the CCS 2024 paper and the released code):

```text
1. Reverse-engineer the M-series TLB (set count, associativity) using the
   hardware performance monitoring unit (PMU).
2. Mistrain the branch predictor of a Spectre gadget inside a syscall.
3. Issue the syscall so it speculatively translates a candidate kernel address.
4. Prime+Probe the data TLB: short probe latency => the candidate was mapped
   (a TLB entry was installed transiently); long latency => unmapped.
5. Sweep candidate slides; the mapped/unmapped boundary reveals the KASLR slide.
```

??? example "Reported results (Jang, Kim, Shin — CCS 2024)"
    - Targets: Apple **M1, M1 Pro, M2, M2 Pro, M2 Max, M3, M3 Pro**.
    - macOS versions **13.1 – 15.1**.
    - Average accuracy **96.28%**; full KASLR break in about **3 seconds**.
    - The TLB is used as a **Prime+Probe** side channel; the gadget runs in
      **speculative execution of system calls**.

!!! warning "Microarchitectural, not a memory-safety bug"
    SysBumps recovers only *layout* information (the KASLR slide). It is a
    derandomization primitive that makes a *separate* memory-corruption exploit
    reliable; on its own it does not read kernel data or execute code.

## Detection

The attack is silent at the architectural level (it relies on transient
execution and TLB timing), so it leaves no syscall-error or crash trace. The
authors' artifact verifies recovered slides out-of-band via a
`kernel_slide.kext` (requires SIP disabled) or dtrace kernel-panic inspection —
i.e., ground-truth tooling, not a defender's detector.

## Mitigation

What stops or blunts this *attack*:

- **Isolate the TLB across the user/kernel boundary** — flushing or partitioning
  TLB state on syscall entry/exit removes the shared side channel the oracle
  depends on (analogous in spirit to [KPTI](kpti.md)'s address-space split, but
  KPTI alone is insufficient here).
- **Constrain speculation in syscall entry** — Spectre-style gadget hardening
  (serialization / barriers on the affected syscall paths) prevents the
  transient kernel-address translation.
- **Stronger / re-randomized KASLR** does not fix the channel but raises the
  work factor; the underlying oracle is the real target.

Conceptually related microarchitectural KASLR breaks:
[TLB/cache KASLR timing oracle](tlb-cache-kaslr-timing-oracle.md),
[prefetch side-channel KASLR break](prefetch-side-channel-kaslr-break.md),
[EntryBleed (KPTI/KASLR)](../kernel/entrybleed-kpti-kaslr-bypass.md).

## References

- [SysBumps: Exploiting Speculative Execution in System Calls for Breaking KASLR in macOS for Apple Silicon (ACM CCS 2024)](https://dl.acm.org/doi/10.1145/3658644.3690189)
- [SysBumps artifact / source (koreacsl/SysBumps)](https://github.com/koreacsl/SysBumps)
- [Korea University CSSL publications](https://css.korea.ac.kr/publications)
