# eBPF verifier ALU sign-extension bypass (CVE-2017-16995)

> `check_alu_op()` sign-extended a 32-bit MOV immediate as if it were 64-bit, so the tracked register value diverged from the real runtime value and bounds checks could be bypassed for OOB kernel R/W (get-rekt, Jann Horn).

## Mechanism

!!! note
    In `check_alu_op()` (`kernel/bpf/verifier.c`), the `BPF_MOV`/`BPF_K` path recorded the
    known immediate without distinguishing operation width. Because `insn->imm` is a signed
    `s32`, it was effectively **sign-extended in all cases**, conflating
    `BPF_ALU64|MOV|K` (sign-extend to 64-bit — correct) with `BPF_ALU|MOV|K` (a 32-bit MOV
    that must zero-pad the upper 32 bits). The verifier's tracked constant (and the derived
    min/max bounds) therefore did not match what the CPU computes for a 32-bit MOV.

For an immediate with the high bit set, the two diverge: a 32-bit `MOV r2, 0xffffffff` at
runtime yields `0x00000000ffffffff` (4294967295), but the buggy verifier modeled
`0xffffffffffffffff` (i.e. `-1`), treating the register as a small negative constant. The
verifier then validates subsequent arithmetic and memory accesses against the *wrong* value.
When such a register is used as an offset in pointer arithmetic, the access the verifier
believes is in-range is far out of range at runtime — an out-of-bounds read/write primitive.

## Walkthrough

The fix exposes the exact defect — the previously unconditional sign-extension is split by
ALU class:

```c
-    __mark_reg_known(regs + insn->dst_reg, insn->imm);
+    if (BPF_CLASS(insn->code) == BPF_ALU64)
+        __mark_reg_known(regs + insn->dst_reg, insn->imm);
+    else
+        __mark_reg_known(regs + insn->dst_reg, (u32)insn->imm);
```

??? example "Mistracking trace (get-rekt-linux-hardened.c)"
    ```
    BPF_MOV32_IMM(BPF_REG_2, 0xFFFFFFFF)        ; runtime r2 = 0x00000000FFFFFFFF
    BPF_JMP_IMM(BPF_JNE, BPF_REG_2, 0xFFFFFFFF, 2)
    BPF_MOV64_IMM(BPF_REG_0, 0)
    BPF_EXIT_INSN()
    ; verifier belief: r2 sign-extended to 0xFFFFFFFFFFFFFFFF (-1), "small negative const"
    ; runtime value:   r2 == 4294967295
    ```

Weaponization: use the mistracked register as the index/offset in a load or store through a
map-value pointer. The verifier approves the access as in-bounds; at runtime the pointer
lands outside the map element, reading or writing kernel memory. The get-rekt exploit
escalates this OOB R/W to root (e.g. overwriting `cred` fields or `modprobe_path`), and the
arithmetic-only bypass sidesteps SMEP/SMAP since no userspace pointer is dereferenced.

!!! warning
    Fix commit `95a762e2c8c9` ("bpf: fix incorrect sign extension in check_alu_op", Jann
    Horn). The bug is unprivileged-exploitable on affected kernels (notably v4.14) unless
    `kernel.unprivileged_bpf_disabled` is set; NVD's coarse version range is imprecise — the
    commit history is authoritative.

## Mitigation

`sysctl kernel.unprivileged_bpf_disabled=1`. The upstream fix masks the immediate to `u32`
for 32-bit ALU ops so the tracked value matches runtime semantics.

## References

- [Rick Larabee: eBPF and Analysis of the get-rekt-linux-hardened.c Exploit for CVE-2017-16995](https://ricklarabee.blogspot.com/2018/07/ebpf-and-analysis-of-get-rekt-linux.html)
- [NVD - CVE-2017-16995](https://nvd.nist.gov/vuln/detail/CVE-2017-16995)
- [Fix commit 95a762e2c8c9 (torvalds/linux mirror)](https://github.com/torvalds/linux/commit/95a762e2c8c942780948091f8f2a4f32fce1ac6f)
