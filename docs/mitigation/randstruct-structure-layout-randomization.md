# RANDSTRUCT structure layout randomization

> Build-time randomization of selected kernel struct field order (originally grsecurity/PaX `GRKERNSEC_RANDSTRUCT`, now `CONFIG_RANDSTRUCT`) so attackers cannot hardcode the offset of a function pointer or credential field within a structure.

## Mechanism

!!! note "Why it works"
    Most kernel exploitation primitives need to know **where a field lives**
    inside a structure: the offset of a function pointer to hijack
    (function pointer overwrite),
    the offset of `modprobe_path` (modprobe path overwrite),
    or fields of `struct cred` (cred overwrite).
    These offsets are normally fixed at compile time, so an exploit can hardcode
    `+0x28` and reuse it everywhere.

    RANDSTRUCT breaks that assumption by **permuting the member layout of
    sensitive structures at build time**, seeded by a per-build random value.
    When the layout is unknown to an attacker, "it becomes much harder for them
    to overwrite specific fields." Crucially, the plugin auto-targets
    **structures that are entirely function pointers** (the classic ops/vtable
    tables), plus anything explicitly marked `__randomize_layout`. The invariant:
    *a field's offset is a per-build secret*, so an offset baked into an exploit
    binary no longer matches the running kernel.

## Walkthrough

**1. Enable it.** Two strength levels are offered:

```text
# Full randomization (strongest)
CONFIG_RANDSTRUCT_FULL=y
#   "Fully randomize the member layout of sensitive structures as much as
#    possible, which may have both a memory size and performance impact."

# Cacheline-aware (weaker, faster)
CONFIG_RANDSTRUCT_PERFORMANCE=y
#   "make a best effort at restricting randomization to cacheline-sized
#    groups of members" — and does NOT randomize bitfields.
```

`RANDSTRUCT` is implemented either by the GCC plugin
(`CONFIG_GCC_PLUGINS`, ported from grsecurity/PaX) or natively when the compiler
has `CC_HAS_RANDSTRUCT`. It selects `MODVERSIONS` because the ABI changes.

**2. The seed.** The permutation is reproducible per build via a seed file:

```text
scripts/gcc-plugins/randomize_layout_seed.h
```

It survives `make clean` (so out-of-tree modules build against the same layout)
and is wiped by `make mrproper` / `make distclean`. A clean tree without the seed
means an attacker (or a forensic tool like Volatility) cannot recover offsets.

**3. Annotating structs.** A driver author opts a struct in or out:

```c
struct my_ops {
        int (*open)(struct inode *, struct file *);
        int (*release)(struct inode *, struct file *);
        /* ... */
} __randomize_layout;          /* force randomization */

struct must_stay_fixed {
        /* ABI-sensitive, hardware-defined order */
} __no_randomize_layout;       /* opt OUT */
```

Structs that are *entirely* function pointers are randomized automatically unless
tagged `__no_randomize_layout`.

**4. Why a hardcoded offset breaks.** An exploit that assumes
`ops->write` is at `+0x10` will, against a RANDSTRUCT kernel, land on a different
member — corrupting an unrelated field or crashing instead of redirecting
control flow. The offset must be re-derived per target, which is generally
infeasible without the source tree and seed.

!!! warning "Build-time, not load-time"
    RANDSTRUCT randomizes **once per build**, not per boot. Every machine running
    the *same* compiled `vmlinux` shares the same layout. A leaked
    `randomize_layout_seed.h`, a distributed binary kernel, or an info leak that
    discloses a member's address all degrade the protection.

## Detection

There is no runtime "detection" of the mitigation by attackers per se, but a
mismatch is observable: modules built against a different seed fail to load, and
forensic tooling (Volatility profiles) built for a vanilla layout silently
mis-parses kernel structures.

## Mitigation

(*Residual risk / bypass.*) RANDSTRUCT only raises the bar; it does not stop an
attacker who can **leak** the needed offset at runtime (a pointer/value
disclosure), who builds against the **same seed** (distribution kernels ship a
fixed binary), or who targets a struct not selected for randomization.
Combine with pointer-leak hardening such as
[kptr-restrict](kptr-restrict.md) to deny the leaks that defeat it.

## References

- LWN. *Randomizing structure layout.* — <https://lwn.net/Articles/722293/>
- kernelconfig.io. *CONFIG_RANDSTRUCT_FULL.* —
  <https://www.kernelconfig.io/config_randstruct_full>
- Linux Kernel Driver DataBase. *CONFIG_GCC_PLUGIN_RANDSTRUCT.* —
  <https://cateee.net/lkddb/web-lkddb/GCC_PLUGIN_RANDSTRUCT.html>
