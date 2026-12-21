# eBPF tail_call OOB via incorrect value range (CVE-2022-2905)

> The verifier checked a constant tail-call index against `tnum_range(0, max_entries-1)`, but a tnum range is a bitmask superset — letting an out-of-bounds index into a `PROG_ARRAY` slip through to an OOB read.

## Mechanism

!!! note
    When the tail-call index register into a `BPF_MAP_TYPE_PROG_ARRAY` is a known constant,
    the verifier validated it with `tnum_range(0, map->max_entries - 1)` and
    `tnum_in(range, reg->var_off)`. But a **tnum range is a bitmask superset**, not an exact
    interval: `tnum_range(0,2)` yields `00XX`, representing `{0,1,2,3}` instead of `{0,1,2}`.
    So `tnum_in` returns true for an index that is actually out of bounds, leading to an
    out-of-bounds read of the prog_array poke descriptor. (NVD: an OOB read when calling
    `bpf_tail_call` with a key larger than the map's `max_entries`.)

## Walkthrough

The fix replaces the tnum-range check with a direct constant comparison, since the index is
a known constant:

```c
- range = tnum_range(0, map->max_entries - 1);
- if (!register_is_const(reg) || !tnum_in(range, reg->var_off))
+ val = reg->var_off.value;
+ max = map->max_entries;
+ if (!(register_is_const(reg) && val < max))
```

A program calls `bpf_tail_call(ctx, &prog_array, key)` with `key == max_entries` (e.g.
where `tnum_range` rounding makes the boundary value pass), and the kernel indexes past the
array's poke descriptors — an OOB read. Impact is information disclosure (CVSS 5.5).

!!! warning
    Fix commit `a657182a5c51` ("bpf: Don't use tnum_range on array range checking for poke
    descriptors", Daniel Borkmann), `Fixes: d2e4c1e6c294`. Affected Linux < 6.0; stable
    backports in 5.10.140 / 5.15.64 / 5.19.6. CVE-2022-49985 is a duplicate record for the
    same patch — do not conflate.

## Mitigation

`sysctl kernel.unprivileged_bpf_disabled=1` blocks unprivileged loading; the fix compares
the concrete constant index directly against `max_entries`.

## References

- [NVD - CVE-2022-2905](https://nvd.nist.gov/vuln/detail/CVE-2022-2905)
- [Fix commit a657182a5c51 (torvalds/linux mirror)](https://github.com/torvalds/linux/commit/a657182a5c5150cdfacb6640aad1d2712571a409)
- [LWN: Linux 5.15.64 announcement](https://lwn.net/Articles/906630/)
