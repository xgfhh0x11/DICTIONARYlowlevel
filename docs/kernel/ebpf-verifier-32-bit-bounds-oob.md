# eBPF verifier 32-bit bounds OOB (CVE-2020-8835)

> The verifier deduced 32-bit register bounds incorrectly after a jmp32, letting an attacker forge a "verified scalar" whose real value differs from the tracked one, yielding OOB kernel R/W (Manfred Paul, Pwn2Own 2020).

## Mechanism

!!! note
    Each BPF register state carries `umin_value`/`umax_value` (unsigned 64-bit range),
    `smin`/`smax` (signed range), and `var_off` (a `tnum` of known/unknown bits). After a
    conditional jump the verifier tightens these bounds for both the taken and fall-through
    branches. The 32-bit jump variants (`BPF_JMP32`) only compare the low 32 bits, so the
    verifier must update the *32-bit* view of the register without over-constraining the
    full 64-bit value. The added helper `__reg_bound_offset32()` tried to refine `var_off`
    by intersecting the low 32 bits of `umin`/`umax`, but the deduction was unsound: if
    `umin` and `umax` happen to share the same low 32 bits, the verifier wrongly concluded
    that **every** value in between also shares them.

The core fallacy: just because `umin` and `umax` both end in `...01` does not mean each
intermediate value does. The true runtime value could be `2`. By loading an unknown value
from a map (verifier assumes arbitrary), constraining it with 64-bit jumps, then issuing a
32-bit comparison, the attacker drives the verifier to a state where its tracked bounds and
`var_off` no longer bound the real register. A sequence like `AND` then `RSH` produces a
register the verifier believes is `0` while the runtime value is `1` — a "fake zero" that
can be multiplied by any scalar to manufacture an arbitrary value the verifier still thinks
is `0`. Used as an offset into a map-value pointer, it passes verification but reads/writes
kernel memory outside the map element.

## Walkthrough

The fix introduces and then later *removes* the unsound 32-bit deduction; the relevant
verifier change is the per-branch 32-bit refinement:

```c
+static void __reg_bound_offset32(struct bpf_reg_state *reg)
+{
+    ...
+    reg->var_off = tnum_or(hi32, tnum_intersect(lo32, range));
+}
...
+    if (is_jmp32) {
+        __reg_bound_offset32(false_reg);
+        __reg_bound_offset32(true_reg);
+    }
```

??? example "Forging a fake-zero register (conceptual instruction trace)"
    ```
    ; r2 = unknown value loaded from a map element
    ; constrain low bits via a 32-bit jump
    BPF_JMP32_IMM(BPF_JNE, BPF_REG_2, 5, 1)   ; mis-tightens 32-bit bounds
    BPF_ALU64_IMM(BPF_AND, BPF_REG_2, 2)
    BPF_ALU64_IMM(BPF_RSH, BPF_REG_2, 1)
    ; verifier belief: r2 == 0   (umax/var_off say "must be 0")
    ; actual runtime:  r2 == 1
    ```
    Multiplying this "zero" by 6000 yields a value the verifier treats as `0` but is `6000`
    at runtime.

Weaponization (from the ZDI writeup):

1. **Defeat ALU sanitation.** The verifier inserts runtime `alu_limit` checks before
   pointer arithmetic. With a pointer `p` into an ~8000-byte map, add `6000` (passes:
   in-bounds), then subtract `6000` carried in the fake-zero register (passes: per-op
   `alu_limit=6000`). Net: `p` now points ~6000 bytes *before* the map, but the verifier
   believes it is still inside.
2. **Arbitrary read.** OOB-read the adjacent `bpf_map` struct (e.g. its `ops`/`btf`
   pointers); overwriting `btf` turns `BPF_OBJ_GET_INFO_BY_FD` into a controlled read,
   leaking pointers and defeating KASLR.
3. **Arbitrary write.** Copy `array_map_ops` into a controlled map, swap a method pointer
   (e.g. `map_push_elem` -> `map_get_next_key`), OOB-write `explmap->ops` to the forged
   vtable, then call `BPF_MAP_UPDATE_ELEM` on a `BPF_MAP_TYPE_STACK` to trigger the
   corrupted op — giving a 32-bit write used to overwrite credentials and gain root.

## Mitigation

`sysctl kernel.unprivileged_bpf_disabled=1` removes unprivileged reach to the verifier.
The upstream fix corrects the 32-bit bounds deduction in `kernel/bpf/verifier.c` so
intermediate values are no longer assumed to match the boundary values.

!!! warning
    Affected: Linux 5.5.0 through early 5.6.x where the jmp32 32-bit bounds path exists.
    Fixed in 5.6.1, 5.5.14, and 5.4.29 (commit `581738a681b6`, "bpf: Provide better
    register bounds after jmp32 instructions"). The same family of 32-bit ALU bounds
    mistracking recurs in later CVEs (e.g. CVE-2021-3490).

## References

- [ZDI: CVE-2020-8835 - Linux Kernel Privilege Escalation via Improper eBPF Program Verification](https://www.thezdi.com/blog/2020/4/8/cve-2020-8835-linux-kernel-privilege-escalation-via-improper-ebpf-program-verification)
- [oss-security: CVE-2020-8835 Linux kernel bpf incorrect verifier vulnerability](https://www.openwall.com/lists/oss-security/2020/03/30/3)
- [Fix commit 581738a681b6 (torvalds/linux mirror)](https://github.com/torvalds/linux/commit/581738a681b6faae5725c2555439189ca81c0f1f)
- [Ubuntu Security - CVE-2020-8835](https://ubuntu.com/security/CVE-2020-8835)
