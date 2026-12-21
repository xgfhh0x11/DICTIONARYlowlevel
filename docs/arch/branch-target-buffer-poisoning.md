# Branch Target Buffer Poisoning

> Train a CPU's indirect-branch predictor from attacker-controlled code so a victim's indirect branch speculatively jumps to an attacker-chosen gadget — the core primitive of Spectre v2 / Branch Target Injection (CVE-2017-5715).

## Mechanism

!!! note "Why it works"
    To avoid stalling on indirect branches (`jmp *%rax`, `call *(%rbx)`), the CPU
    predicts the target from history stored in the **Branch Target Buffer (BTB)**
    and indirect predictor, then *speculatively* executes there. Prediction is
    indexed by only the **low virtual-address bits** of the branch and (for
    indirect branches) the **Branch History Buffer (BHB)** — not the full address,
    not the physical address, and historically not the privilege level or PID.

    Because indexing is partial and shared, an attacker who executes a branch at a
    *congruent* virtual address can install a malicious target into the same
    predictor entry. When the victim later reaches its indirect branch, the CPU
    speculatively jumps to the **poisoned target** (a "disclosure gadget") before
    resolving the real one. The gadget's transient loads leave a microarchitectural
    footprint that is recovered with a covert channel such as
    [Flush+Reload](../sidechannel/flush-reload.md).

In the original disclosure, Kocher et al. found that to mistrain the predictor
"only the virtual addresses need to be mimicked; physical addresses, timing, and
process ID do not appear to matter." The collision substrate this relies on is
[BTB collision](btb-collision.md); the in-/out-of-place training variants are
catalogued under [Spectre-BTB](../sidechannel/spectre-btb.md).

## Walkthrough

The attacker and victim must agree on a predictor entry; the attacker repeatedly
"teaches" that entry to point at a gadget, then triggers the victim.

**1. Locate a victim indirect branch and a disclosure gadget.** In a kernel
target this is an indirect `call`/`jmp` reachable from a syscall, with a gadget
that does an attacker-influenced dependent load:

```asm
; victim: indirect branch the CPU will mispredict
    jmp   *function_ptr        ; architecturally -> legit handler
; gadget (lives elsewhere in victim address space):
    mov   rax, [rdi]           ; rdi attacker-influenced
    mov   rax, [rbx + rax*64]  ; secret-dependent cache line  -> covert channel
```

**2. Mistrain the predictor.** Execute a branch at the *same low-bit virtual
address* as the victim branch, steering it to the gadget address many times so
the BTB/IBP entry caches the gadget target:

```text
for i in 0..N:
    set up BHB to match victim's branch history
    execute branch@<congruent VA>  ->  gadget_addr    # poison the entry
```

**3. Invoke the victim and recover.** Enter the victim (e.g. `syscall`); it
mispredicts to the gadget, which speculatively touches a secret-dependent line.
Then probe the channel:

```text
$ ./recover
flush probe array (256 lines)
syscall -> victim indirect branch (mispredicts to gadget)
reload probe array, time each line:
  line 0x41 = 78 cycles  (HIT)  <- leaked secret byte = 0x41
  all others > 200 cycles (MISS)
```

!!! warning "BHB must match for indirect branches"
    Modern indirect predictors fold in global branch history (BHB). If your
    training path's history differs from the victim's, the entries won't alias and
    poisoning silently fails. You must replay a branch sequence that produces the
    same BHB state — see
    [Branch History Buffer Fingerprinting](branch-history-buffer-fingerprinting.md)
    and [Indirect Branch Predictor Mistraining](indirect-branch-predictor-mistraining.md).

## Detection

- No clean architectural signature; the *exfiltration* stage shows as anomalous
  LLC-miss / Flush+Reload timing patterns observable via `perf` counters.
- `/sys/devices/system/cpu/vulnerabilities/spectre_v2` reports whether the
  running kernel believes it is mitigated.

## Mitigation

- **Retpoline** — replace indirect branches with a return trampoline that steers
  speculation into a benign loop, so the BTB is never consulted.
- **IBPB** (Indirect Branch Prediction Barrier) — flush the predictor on context
  switch / privilege transition so attacker training does not survive.
- **IBRS / enhanced IBRS (eIBRS)** — hardware restricts cross-privilege use of
  predictions; eIBRS enables protection once at boot.
- **STIBP** — prevents a sibling SMT thread from poisoning the other thread's
  predictor.

See the kernel write-up at
[Spectre v2 / Branch Target Injection](../kernel/spectre-v2-branch-target-injection.md).

## References

- Paul Kocher et al. *Spectre Attacks: Exploiting Speculative Execution.* IEEE S&P 2019 — <https://www.cs.sfu.ca/~ashriram/Courses/CS7ARCH/papers/Kocher-security-2019.pdf>
- *Spectre Side Channels* — The Linux Kernel documentation — <https://docs.kernel.org/admin-guide/hw-vuln/spectre.html>
- *CVE-2017-5715 (Spectre, Variant 2)* — WikiChip — <https://en.wikichip.org/wiki/cve/cve-2017-5715>
