# eBPF improper program verification OOB (CVE-2020-8835)

> The verifier's 32-bit jump bounds refinement marked register bits "known" that were not, letting a register the verifier believes is 0 hold 1 at runtime — an OOB read/write primitive (Manfred Paul, Pwn2Own 2020).

## Mechanism

!!! note
    After a 32-bit conditional jump (`is_jmp32`), `__reg_bound_offset32()` in
    `kernel/bpf/verifier.c` refined the register's tnum by intersecting its low 32 bits
    with `tnum_range(reg->umin_value & mask, reg->umax_value & mask)`. This wrongly assumed
    every value between the low-32 bounds shares the bounds' bit pattern. As ZDI put it:
    just because `umin` and `umax` both end in `00...01` does not mean each value between
    them does. Bits get marked "known" that are not, so the attacker crafts a register the
    **verifier models as 0 but which is 1 at runtime**.

The buggy refinement:

```c
static void __reg_bound_offset32(struct bpf_reg_state *reg)
{
    u64 mask = 0xffffFFFF;
    struct tnum range = tnum_range(reg->umin_value & mask, reg->umax_value & mask);
    struct tnum lo32  = tnum_cast(reg->var_off, 4);
    struct tnum hi32  = tnum_lshift(tnum_rshift(reg->var_off, 32), 32);
    reg->var_off = tnum_or(hi32, tnum_intersect(lo32, range));
}
```

Multiplying that fake-zero by a scale (e.g. 6000) and subtracting from a map-value pointer
passes verification (offset believed 0) but is out of bounds at runtime.

## Walkthrough

The exploit converts the OOB into arbitrary kernel R/W over a BPF map:

1. Craft the register so the verifier sees `0` and runtime sees `1`; build an OOB
   map-element pointer with it.
2. OOB-overwrite the map's `btf` pointer, then read it back via `BPF_OBJ_GET_INFO_BY_FD`
   (the `btf_id` field) — an arbitrary read.
3. Copy `array_map_ops` into map data and repoint `map_push_elem` to `map_get_next_key`
   (gadget `*next = index + 1;`) for a controlled write.
4. Walk `init_pid_ns` to the `cred` struct and zero `uid`/`gid` (or overwrite
   `modprobe_path`) for root.

!!! warning
    The bug was introduced by `581738a681b6` ("provide better register bounds after jmp32",
    mainline 5.5) and **fixed by a straight revert** in `f2d67fec0b43` ("Undo incorrect
    __reg_bound_offset32 handling"). Fixed in 5.6.1 / 5.5.14 / 5.4.29. Unprivileged
    exploitation requires `unprivileged_bpf_disabled` to be off.

## Mitigation

`sysctl kernel.unprivileged_bpf_disabled=1` removes the attack surface for non-root; the
upstream fix removed the faulty refinement entirely. `CONFIG_BPF_JIT_ALWAYS_ON` and slab
hardening reduce post-OOB exploitability but not the verifier flaw itself.

## References

- [ZDI: CVE-2020-8835 Linux Kernel Privilege Escalation via Improper eBPF Program Verification](https://www.thezdi.com/blog/2020/4/8/cve-2020-8835-linux-kernel-privilege-escalation-via-improper-ebpf-program-verification)
- [NVD - CVE-2020-8835](https://nvd.nist.gov/vuln/detail/CVE-2020-8835)
- [Fix commit f2d67fec0b43 (torvalds/linux mirror)](https://github.com/torvalds/linux/commit/f2d67fec0b43edce8c416101cdc52e71145b5fef)
