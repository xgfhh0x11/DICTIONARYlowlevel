# eBPF verifier ALU32 bounds-tracking bypass (CVE-2021-3490)

> The 32-bit bitwise-op bounds helpers returned early without updating subreg bounds when the low 32 bits were const but the upper were unknown — leaving contradictory bounds the verifier mis-evaluates into OOB R/W (Manfred Paul).

## Mechanism

!!! note
    `scalar32_min_max_and()`, `scalar32_min_max_or()`, and `scalar32_min_max_xor()` in
    `kernel/bpf/verifier.c` each began with `if (src_known && dst_known) return;`, where
    "known" used `tnum_subreg_is_const()` (lower 32 bits only). They assumed the 64-bit
    sibling path would fix the register, but that path uses `tnum_is_const()` (all 64 bits).
    When the **low 32 bits are const but the upper 32 are unknown**, the function returned
    without updating the 32-bit bounds (`{u,s}32_{min,max}_value`), leaving them
    contradictory — e.g. `u32_min_value = 1`, `u32_max_value = 0`.

Downstream `adjust_ptr_min_max_vals()` mis-evaluates those bounds, letting the attacker
build a register the verifier thinks is 0 but is 1 at runtime, slipping an OOB map-pointer
offset past the static check.

## Walkthrough

The fix restores the missing subreg update:

```c
if (src_known && dst_known) {
    __mark_reg32_known(dst_reg, var32_off.value);   /* was: return; */
    return;
}
```

chompie1337's exploit chain ("Kernel Pwning with eBPF: a Love Story"): drive the bad bounds
to convert a map pointer to a scalar (leak), then use the verifier-vs-runtime mismatch to
get OOB access into an array-map element -> arbitrary kernel R/W -> overwrite `array_map_ops`
/ walk `init_pid_ns` to the `cred` struct -> set uid 0.

!!! warning
    Introduced by `3f50f132d840` (ALU32 tracking, 5.7-rc1) and `2921c90d4718` (xor variant,
    5.10-rc1); fixed by `049c4e13714e` ("Fix alu32 const subreg bound tracking on bitwise
    operations", v5.13-rc4). Backported to 5.12.4 / 5.11.21 / 5.10.37. Exact line numbers in
    third-party writeups are unverified.

## Mitigation

`sysctl kernel.unprivileged_bpf_disabled=1` for non-root; the fix marks the 32-bit subreg
known so bounds stay consistent.

## References

- [NVD - CVE-2021-3490](https://nvd.nist.gov/vuln/detail/CVE-2021-3490)
- [Kernel Pwning with eBPF: a Love Story (chompie1337)](https://chomp.ie/Blog+Posts/Kernel+Pwning+with+eBPF+-+a+Love+Story)
- [Exploit: Linux_LPE_eBPF_CVE-2021-3490 (chompie1337)](https://github.com/chompie1337/Linux_LPE_eBPF_CVE-2021-3490)
- [Fix commit 049c4e13714e (torvalds/linux mirror)](https://github.com/torvalds/linux/commit/049c4e13714ecbca567b4d5f6d563f05d431c80e)
