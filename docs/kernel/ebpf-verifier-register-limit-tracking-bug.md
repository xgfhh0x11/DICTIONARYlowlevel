# eBPF verifier register-limit tracking bug (CVE-2023-2163)

> `backtrack_insn()` failed to mark the source register precise on register-vs-register conditionals, so the verifier pruned an unsafe path it thought was equivalent — arbitrary kernel R/W (Google Buzzer/fuzzing find).

## Mechanism

!!! note
    For the jmp/jmp32 instruction class, `backtrack_insn()` (the precision-tracking
    backtracker in `kernel/bpf/verifier.c`) only handled `call`/`exit`; for all other
    conditionals the precision masks remained as-is. So when `r6` depended on `r9` but only
    `r6` was marked precise, `r9` was never marked precise. Missing that taint makes the
    verifier judge two states equivalent and **prune** — skipping the unsafe path that is
    actually taken at runtime.

Example states the commit cites: old `R6_rwD=Pscalar() R9_rwD=0` vs new
`R6_w=scalar(umax=...) R9_w=-2147483648`. `r9` differs (0 vs `0x80000000`) but, lacking the
precise flag, is not counted, so the safe pruning is wrong. At runtime `r6=0x400`,
`r9=0x80000000`, producing an OOB map access.

## Walkthrough

The PoC tail performs OOB read+write the verifier believed was in-bounds:

```
21: (77) r6 >>= 10
22: (27) r6 *= 8192
23: (bf) r1 = r0
24: (0f) r0 += r6          ; verifier thinks r6==0; runtime large -> OOB
25: (79) r3 = *(u64 *)(r0 +0)   ; OOB read
26: (7b) *(u64 *)(r1 +0) = r3   ; write back into map_value
27: (95) exit
```

Per NVD, this yields "unsafe code paths being incorrectly marked as safe, resulting in
arbitrary read/write in kernel memory, lateral privilege escalation, and container escape."
Requires `CAP_BPF` or `CAP_SYS_ADMIN`.

!!! warning
    Fix commit `71b547f56124` ("Fix incorrect verifier pruning due to missing register
    precision taints", Daniel Borkmann), `Fixes: b5dc0163d8fd`. Affected 5.4 through before
    6.3; patched in 5.4.242 / 5.10.179 / 5.15.109 / 6.1.26 / 6.2.13 / 6.3. The fix adds a
    `BPF_SRC == BPF_X` branch that ORs both `sreg` and `dreg` into `reg_mask`. (Note: this
    CVE is *not* in `find_equal_scalars`/`sync_linked_regs`.)

## Mitigation

`sysctl kernel.unprivileged_bpf_disabled=1` and dropping `CAP_BPF` from unprivileged
contexts; the fix restores precision propagation so the unsafe path is no longer pruned and
the program is rejected ("math between map_value pointer and register with unbounded min
value is not allowed").

## References

- [NVD - CVE-2023-2163](https://nvd.nist.gov/vuln/detail/CVE-2023-2163)
- [Google Security Research: CVE-2023-2163 PoC and analysis](https://google.github.io/security-research/pocs/linux/cve-2023-2163/)
- [GHSA-j87x-j6mh-mv8v advisory](https://github.com/google/security-research/security/advisories/GHSA-j87x-j6mh-mv8v)
- [Fix commit 71b547f56124 (torvalds/linux mirror)](https://github.com/torvalds/linux/commit/71b547f561247897a0a14f3082730156c0533fed)
