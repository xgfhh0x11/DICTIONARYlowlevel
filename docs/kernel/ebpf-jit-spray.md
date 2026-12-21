# eBPF JIT spray

> Encode native shellcode bytes inside a BPF program's immediate constants so the JIT emits them into executable kernel memory, then jump to the planted payload — defeated by constant blinding.

## Mechanism

!!! note
    A BPF program's 32-bit immediate constants (e.g. `BPF_LD`/`BPF_MOV imm`) are emitted by
    the JIT verbatim into native machine code. By choosing immediates that encode x86
    shellcode bytes, an attacker plants executable bytes into a kernel JIT page.
    Historically those pages were **RWX at predictable addresses** with no ASLR on the JIT
    region, so the attacker jumps to (or slides into) the embedded payload. Originated by
    Keegan McAllister, "Attacking hardened Linux systems with kernel JIT spraying" (2012).

## Walkthrough

The idea: a chain of immediate loads whose encoded bytes form a NOP-sled + payload. The
attacker then transfers control to a guessed address inside the sprayed RWX region. (Modern
kernels make JIT pages read-only/executable and randomized, so this requires defeating the
defenses below.)

The decisive mitigation is **constant blinding**, added in commit `4f3446bb809f`
("bpf: add generic constant blinding for use in jits", Linux 4.7). `bpf_jit_blind_constants()`
clones the program and rewrites each constant-bearing instruction via `bpf_jit_blind_insn()`
using a hidden auxiliary register `BPF_REG_AX` (`#define BPF_REG_AX MAX_BPF_REG`):

```
BPF_REG_AX = (random_key ^ imm)
BPF_REG_AX ^= random_key
REG OP BPF_REG_AX
```

The real constant never appears as a controllable immediate — it is split across an XOR with
a per-instruction random key, so the attacker can no longer place chosen bytes in the JIT
output. Controlled by `net.core.bpf_jit_harden`: `0` off (default), `1` blind for
unprivileged, `2` blind for all.

!!! warning
    Even with blinding, the JIT region's placement was a research target — Reshetova et al.,
    "Randomization Can't Stop BPF JIT Spray" (Black Hat EU 2016) — so blinding plus page
    hardening, not blinding alone, is the real defense.

## Mitigation

- `net.core.bpf_jit_harden=2` — constant blinding for all users.
- `CONFIG_BPF_JIT_ALWAYS_ON`; JIT pages made read-only + executable (`set_memory_ro` /
  `set_memory_x`) instead of RWX.
- `kernel.unprivileged_bpf_disabled=1` / `BPF_UNPRIV_DEFAULT_OFF` removes the unprivileged
  attack surface entirely.

## References

- [Fix/feature commit 4f3446bb809f — generic constant blinding (torvalds/linux mirror)](https://github.com/torvalds/linux/commit/4f3446bb809f20ad56cadf712e6006815ae7a8f9)
- [Randomization Can't Stop BPF JIT Spray (Reshetova et al., Black Hat EU 2016)](https://www.blackhat.com/docs/eu-16/materials/eu-16-Reshetova-Randomization-Can't-Stop-BPF-JIT-Spray-wp.pdf)
- [KSPP study: BPF hardening](https://samsung.github.io/kspp-study/bpf.html)
