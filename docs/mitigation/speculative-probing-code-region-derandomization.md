# Speculative Probing Code-Region Derandomization (BlindSide variant)

> Crash-suppressed speculative control-flow hijacking turns a single memory write into a blind probing primitive that derandomizes kernel code (KASLR and even fine-grained / execute-only schemes) with no crashes.

## Mechanism

!!! note
    Conceptual: WHY it works, the invariant/theory.

Classic BROP (Blind Return-Oriented Programming) probes an unknown
address space by overwriting a return address and *observing whether the
process crashes*. The crash/no-crash oracle leaks one bit of layout
information per attempt — but every wrong guess produces an observable
fault (a crashed worker, a kernel oops). Defenders therefore detect or
rate-limit probing, and in the kernel a single wrong probe is usually
fatal to the whole system.

BlindSide ("Speculative Probing") removes the crash. The core insight is
that **faults raised inside a speculation window are squashed when the
processor rolls back the misspeculated path** — they never become
architectural exceptions. By steering speculation (e.g. via a poisoned
conditional branch or a memory-corruption-based *speculative* control-flow
hijack) into a probe of an attacker-chosen address, the attacker can:

- dereference / call an address that may or may not be mapped/valid,
- have the CPU speculatively execute down that path if the address is
  "good", touching a cache line as a side effect,
- and suffer **no architectural crash** if the address is "bad", because
  the fault is suppressed along with the rest of the misspeculated work.

The probe result is then read back over a microarchitectural side channel
(typically a Flush+Reload cache covert channel), not a crash oracle. This
is the invariant BlindSide relies on: *speculative execution executes the
transient path and discards architectural state, including faults, while
leaving microarchitectural state (cache) observable.*

Because the oracle is silent, the attacker can repeat it millions of times
to:

1. **Break KASLR** — locate the kernel base / known code regions by
   probing candidate addresses until one "hits".
2. **Mount Speculative BROP** — find ROP-style gadgets blindly, scanning
   code without ever crashing, the way BROP scans but speculatively.
3. **Defeat fine-grained and arbitrary-strong randomization**, including
   execute-only memory (XOM), because speculative reads/calls can leak
   code-region contents that XOM forbids architecturally, enabling
   data-only or JIT-ROP-style follow-ups.

The attack assumes a memory write vulnerability (the classic precondition
for control-flow hijacking) and a usable speculation primitive plus cache
side channel. It was demonstrated against Intel Skylake–Coffee Lake and
AMD Zen+ / Zen 2 class cores, and the authors showed a fully remote KASLR
break in under 4 minutes.

## Walkthrough

The attack itself requires a vulnerable target and microarchitectural
measurement; below is a defender-oriented walkthrough you can run on an
authorized lab box to reason about the preconditions and observe the
mitigations.

Confirm whether speculation-class mitigations that BlindSide depends on
(branch prediction control) are active:

```bash
grep -r . /sys/devices/system/cpu/vulnerabilities/ 2>/dev/null
```

Expected (example) output on a mitigated host:

```
/sys/devices/system/cpu/vulnerabilities/spectre_v2:Mitigation: Retpolines, IBPB: conditional, ...
/sys/devices/system/cpu/vulnerabilities/spectre_v1:Mitigation: usercopy/swapgs barriers and __user pointer sanitization
```

Check whether KASLR (the thing BlindSide derandomizes) is even enabled:

```bash
# 'nokaslr' on the cmdline disables it; its absence means KASLR is on
cat /proc/cmdline
# Compare a known symbol's runtime address across two boots to see entropy
sudo grep ' _stext$' /proc/kallsyms
```

Expected: the address of `_stext` differs between boots when KASLR is
active (you may need `kptr_restrict=0` to see real values — see
[kptr-restrict](kptr-restrict.md)).

The conceptual probing loop the attacker drives looks like this
(pseudo-code; it is the *speculative* path, not architectural):

```c
/* attacker controls a speculative control-flow hijack that lands here */
if (mispredicted_condition) {       /* squashed after resolution */
    probe = *(volatile char *)guess; /* fault suppressed if 'guess' bad */
    reload_line[ probe ];            /* cache footprint = leaked bit */
}
/* architecturally: nothing happened, NO crash */
```

The attacker then times `reload_line[]` with Flush+Reload to learn whether
`guess` was a valid mapping, repeating across the candidate KASLR range
until the kernel base is recovered.

## Detection

- BlindSide is specifically designed to be *crash-free*, so the classic
  signal (repeated segfaults / kernel oopses from BROP scanning) is
  largely absent. Do not rely on crash counts.
- High-rate Flush+Reload activity (cache-flush instructions, abnormal LLC
  miss patterns) is the residual signal; CPU performance-counter
  monitoring for anomalous cache-eviction rates is the realistic
  detection surface, though it is noisy.

## Mitigation

- **Eliminate the speculation primitive.** BlindSide hijacks control flow
  speculatively; software/hardware control-flow integrity that constrains
  *speculative* targets raises the bar. The authors note coarse CFI is
  insufficient. See [kernel-control-flow-integrity](kernel-control-flow-integrity.md)
  and [fineibt](fineibt.md).
- **Keep speculation-control mitigations on** (IBPB/IBRS/retpoline) so the
  attacker cannot easily poison branch prediction —
  see [retpoline](retpoline.md) and
  [indirect-branch-prediction-barrier](indirect-branch-prediction-barrier.md).
- Randomization alone (even fine-grained / execute-only) is not a
  durable defense here, since speculative reads bypass the architectural
  XOM guarantee — see
  [kernel-address-space-layout-randomization](kernel-address-space-layout-randomization.md).

## References

- [Speculative Probing: Hacking Blind in the Spectre Era (BlindSide, CCS 2020 PDF)](https://download.vusec.net/papers/blindside_ccs20.pdf)
- [VUSec BlindSide project page](https://www.vusec.net/projects/blindside/)
- [The Register: Don't be BlindSided — speculative memory probing bypasses kernel defenses](https://www.theregister.com/2020/09/10/dont_be_blindsided_speculative_memory/)
