# eBPF ALU32 bounds-tracking container escape (CVE-2021-3490)

> The eBPF verifier's `scalar32_min_max_and/or/xor` helpers failed to update 32-bit bounds for bitwise ops, leaving a register the verifier believes is constrained but which is unbounded at runtime — usable for out-of-bounds read/write on a BPF map and full local privilege escalation / container escape.

## Mechanism

!!! note "Why a missed 32-bit bounds update defeats the verifier"
    The eBPF verifier proves memory safety by tracking, for every register,
    both a `tnum` (known/unknown bits) and numeric bounds in two widths:
    64-bit (`umin_value`/`umax_value`, `smin`/`smax`) and 32-bit
    (`u32_min_value`/`u32_max_value`, `s32_min`/`s32_max`). After every ALU
    op the verifier must recompute *all* of these so that the static bounds
    soundly over-approximate every runtime value the register can hold. If
    any bound is left wider-than-true or, worse, internally inconsistent, the
    safety proof is unsound.

    For bitwise ops the 32-bit half is handled by `scalar32_min_max_and`,
    `scalar32_min_max_or`, and `scalar32_min_max_xor`. The bug:

    ```c
    /* scalar32_min_max_and (buggy) */
    bool src_known = tnum_subreg_is_const(src_reg->var_off);
    bool dst_known = tnum_subreg_is_const(dst_reg->var_off);
    ...
    if (src_known && dst_known)
        return;   /* assumes the 64-bit handler already set bounds */
    ```

    `tnum_subreg_is_const()` only checks that the **low 32 bits** are
    constant. The early `return` assumes the 64-bit sibling
    `scalar_min_max_and()` will have finalised the bounds — but that function
    gates on `tnum_is_const()`, which requires **all 64 bits** constant. So
    when a register has known low 32 bits but unknown high bits, the 32-bit
    handler bails *and* the 64-bit handler also declines, and the 32-bit
    bounds are never updated.

    The leftover values are the pre-op defaults, which can be inverted:

        u32_min_value = 1
        u32_max_value = 0     (umin > umax: impossible, yet accepted)

    With `umin > umax` the verifier's subsequent reasoning (conditional
    jumps, scalar arithmetic) can be steered so the verifier concludes a
    register holds a small, in-bounds value (e.g. `0`) while at runtime it
    holds something else (e.g. `1`, then scaled up). That register is then
    used as an index/offset into a BPF map value, giving an out-of-bounds
    read and write past the map's backing allocation — kernel memory the
    program was never authorised to touch.

    The AND/OR variants were introduced in commit `3f50f132d840` ("bpf:
    Verifier, do explicit ALU32 bounds tracking", v5.7-rc1) and the XOR
    variant in `2921c90d4718` ("bpf: Fix a verifier failure with xor",
    v5.10-rc1). The fix is commit `049c4e13714e` (v5.13-rc4, backported to
    5.12.4 / 5.11.21 / 5.10.37). Because unprivileged eBPF was enabled by
    default on stock Ubuntu, the bug reaches LPE and container escape from an
    ordinary user / container.

## Walkthrough

The reference exploit is Manfred Paul's bug, weaponised by chompie1337
(tested on Ubuntu 20.04.02 / 20.10, kernels 5.8.0-25.26 through 5.8.0-52.58,
and 21.04 5.11.0-16.17).

**1. Create the unknown scalar.** Load a value from a BPF array map; the
verifier marks it fully unknown:

```c
// after bpf_map_lookup_elem + deref:
// reg.var_off = {mask: 0xffffffffffffffff, value: 0x0}  (entirely unknown)
```

**2. Constrain the low 32 bits to a known constant.** Mask/add so the low
half is known (`1`) while the high half stays unknown — exactly the state
`tnum_subreg_is_const` calls "const" but `tnum_is_const` does not:

```c
val &= 0x...;   // force low 32 bits known
val += 1;       // low 32 bits == 1, high 32 bits still unknown
```

**3. Trigger the missed update.** AND with a 64-bit constant whose high
half is non-trivial so the 64-bit handler also declines:

```c
val &= 0x100000002ULL;   // hits scalar32_min_max_and early-return path
// verifier now leaves u32_min_value=1, u32_max_value=0 (inverted)
```

**4. Forge an "in-bounds" offset.** Using conditional jumps and arithmetic
on the corrupted register, build a value the verifier proves is `0` (and
therefore a safe offset) but which is non-zero at runtime. Use it as the
index into a second map value:

```
verifier's view:  offset == 0   -> access is in bounds, program accepted
runtime reality:  offset != 0   -> read/write lands past the map allocation
```

**5. OOB read/write -> arbitrary kernel R/W.** The OOB lands in adjacent
slab/heap objects. The exploit reads neighbouring `bpf_map` metadata to
leak addresses and corrupts an adjacent map's data pointer, bootstrapping
arbitrary kernel read and write.

**6. Privilege escalation.** With arbitrary R/W, overwrite the current
task's `cred` to uid 0 (see ../kernel/cred-struct-overwrite.md and
../kernel/commit-creds.md). The kernel-level R/W is process- and
namespace-agnostic, so the same primitive escapes a container by editing the
host kernel's task credentials / namespace pointers directly.

??? example "Expected successful run (chompie1337 PoC)"
    ```
    $ ./exploit
    [*] creating bpf maps...
    [*] loading ebpf program (triggers verifier bug)...
    [+] program accepted by verifier
    [*] leaking kernel addresses via OOB read...
    [+] kernel base: 0xffffffff8....
    [*] obtaining arbitrary read/write...
    [*] overwriting cred struct...
    [+] got root!
    # id
    uid=0(root) gid=0(root) groups=0(root)
    ```

## Detection

- The bug is a verifier-acceptance flaw, so a well-formed malicious program
  loads silently — there is no error to log. Detect at the policy layer:
  audit `bpf()` syscalls (`BPF_PROG_LOAD`) from unprivileged / containerised
  processes via auditd or a Falco rule.
- On patched kernels the same program is rejected with a verifier error
  ("math between ... pointer and register with unbounded ...").

## Mitigation

- Patch to a kernel containing commit `049c4e13714e` (5.13-rc4, or backports
  5.12.4 / 5.11.21 / 5.10.37).
- Set `kernel.unprivileged_bpf_disabled=1` so non-root / non-`CAP_BPF`
  processes cannot load eBPF programs — this removes the attack surface for
  this class of verifier bug entirely.
- For containers, drop `CAP_BPF`/`CAP_SYS_ADMIN` and apply a seccomp profile
  blocking the `bpf` syscall.

## References

- [chompie1337 — Kernel Pwning with eBPF: a Love Story](https://chomp.ie/Blog+Posts/Kernel+Pwning+with+eBPF+-+a+Love+Story)
- [chompie1337 — Linux_LPE_eBPF_CVE-2021-3490 (PoC)](https://github.com/chompie1337/Linux_LPE_eBPF_CVE-2021-3490)
- [oss-security — CVE-2021-3490 disclosure (commit hashes, affected versions)](https://www.openwall.com/lists/oss-security/2021/05/11/11)
