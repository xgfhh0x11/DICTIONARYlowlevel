# One-location hammering

> Inducing Rowhammer bit flips by repeatedly accessing a *single* address, relying on the memory controller's row-policy to close and reopen the row instead of an attacker-driven second aggressor.

## Mechanism

!!! note
    Single- and double-sided Rowhammer require the attacker to alternate between two
    (or more) different rows in the same bank so that each access forces the row
    buffer to close one row and open another — the activations are what disturb the
    neighbors. One-location hammering removes the second aggressor entirely: the
    attacker keeps hammering *one* address as fast as possible. It works because
    modern memory controllers use an aggressive, performance-oriented row policy
    (closed-page or adaptive) that **preemptively closes the open row** rather than
    keeping it open. Each subsequent access to the single address then has to
    re-activate the row, so a stream of accesses to one location produces a stream
    of activations — enough to hammer adjacent rows.

Gruss et al. introduced one-location hammering and used it to flip opcode bits in
the `sudo` binary, gaining root. Its significance is that it needs no knowledge of
the DRAM bank/row addressing function (no need to find a same-bank partner row)
and works on systems whose controller closes rows eagerly, broadening where
Rowhammer applies.

## Walkthrough

The hammer loop touches and flushes a single address in a tight loop:

```c
// One aggressor address; rely on the controller to close+reopen the row.
volatile char *p = target;
for (uint64_t i = 0; i < HAMMER_COUNT; i++) {
    *p;                                   // access -> activation (row reopened)
    asm volatile("clflush (%0)" :: "r"(p) : "memory");
    asm volatile("mfence");
}
```

Whether it produces flips depends on the controller's policy, so the attacker
first checks that single-address hammering actually drives activations:

```text
Prerequisite : memory controller uses a closed/adaptive row policy that
               proactively closes the open row between accesses.
Test         : hammer one address over a templated victim region; if flips
               appear, the policy is exploitable on this platform.
Use case     : flip opcode bytes in a setuid binary (e.g. sudo) loaded in a
               neighboring row -> privilege escalation (Gruss et al.).
```

## Detection

Like all Rowhammer, the activation rate to a small set of rows is anomalous;
performance counters tracking DRAM activations or LLC-bypassing access bursts
expose it. One-location hammering's single hot address can actually be a *cleaner*
signal than multi-aggressor patterns.

## Mitigation

- TRR/PRAC, ECC, and higher refresh reduce flips regardless of aggressor count.
- Memory controllers that keep rows open longer (open-page policy) blunt the
  technique, since fewer re-activations occur per access.

## References

- [Another Flip in the Wall of Rowhammer Defenses (Gruss et al., IEEE S&P 2018)](https://arxiv.org/abs/1710.00551)
- [Half-Double: Hammering From the Next Row Over (USENIX 2022, background on hammer patterns)](https://www.usenix.org/system/files/sec22-kogler-half-double.pdf)
