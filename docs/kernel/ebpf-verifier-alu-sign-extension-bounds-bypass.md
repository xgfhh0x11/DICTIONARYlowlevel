# eBPF verifier ALU sign-extension bounds bypass (CVE-2017-16995)

> The verifier sign-extended a 32-bit MOV immediate as if it were 64-bit, so its tracked register value diverged from the real runtime value — defeating bounds checks for OOB R/W (Jann Horn).

## Mechanism

!!! note
    In `check_alu_op()` (`kernel/bpf/verifier.c`), the `BPF_MOV`/`BPF_K` immediate path
    recorded the known value with `__mark_reg_known(regs + insn->dst_reg, insn->imm)`.
    Because `insn->imm` is a signed `s32`, it was implicitly **sign-extended in all cases**,
    failing to distinguish `BPF_ALU64|MOV|K` (sign-extend to 64-bit — correct) from
    `BPF_ALU|MOV|K` (a 32-bit MOV that must zero-pad the upper bits).

For an immediate with the high bit set (e.g. `0xffffffff`), the verifier modeled
`0xffffffffffffffff` while the 32-bit MOV at runtime produces `0x00000000ffffffff`. The
tracked min/max bounds diverge from the real register, so a value the bounds-check treats as
in-range is something else at runtime, and pointer-arithmetic validation passes for an
out-of-range offset.

## Walkthrough

The fix shows the exact defect — the unconditional sign-extension:

```diff
-            __mark_reg_known(regs + insn->dst_reg, insn->imm);
+            if (BPF_CLASS(insn->code) == BPF_ALU64) {
+                __mark_reg_known(regs + insn->dst_reg, insn->imm);
+            } else {
+                __mark_reg_known(regs + insn->dst_reg, (u32)insn->imm);
+            }
```

Weaponization: use the mistracked register as the offset in a load/store through a
map-value pointer. The verifier believes the access is in-bounds; at runtime it reads or
writes kernel memory outside the map element — an OOB R/W primitive that is escalated to
root (e.g. overwrite `cred` or `modprobe_path`).

!!! warning
    Fix commit `95a762e2c8c9` ("fix incorrect sign extension in check_alu_op()", Jann Horn),
    `Fixes: 484611357c19`. The bug is present from v4.9 and is unprivileged-exploitable from
    v4.14 unless `unprivileged_bpf_disabled` is set. NVD's "through 4.4" range is imprecise;
    the commit history (4.9+) is authoritative.

## Mitigation

`sysctl kernel.unprivileged_bpf_disabled=1`; the upstream fix masks the immediate to `u32`
for 32-bit ALU ops so the tracked value matches runtime.

## References

- [NVD - CVE-2017-16995](https://nvd.nist.gov/vuln/detail/CVE-2017-16995)
- [oss-security: Linux >=4.9 eBPF memory corruption bugs (Jann Horn)](https://www.openwall.com/lists/oss-security/2017/12/21/2)
- [Fix commit 95a762e2c8c9 (torvalds/linux mirror)](https://github.com/torvalds/linux/commit/95a762e2c8c942780948091f8f2a4f32fce1ac6f)
- [LWN: KASLR and eBPF verifier fixes](https://lwn.net/Articles/742169/)
