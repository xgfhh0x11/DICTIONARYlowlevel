# STRUCTLEAK structure auto-init

> A GCC-plugin hardening (ported from grsecurity/PaX) that zero-initializes on-stack structures the compiler would otherwise leave uninitialized, closing a common source of kernel stack infoleaks.

## Mechanism

`CONFIG_GCC_PLUGIN_STRUCTLEAK` is a GCC plugin that finds local structure
variables which are left uninitialized and inserts a zero-initialization for
them. Depending on the chosen coverage level it targets either structures that
contain a `__user` attribute, structures passed by reference, or all such
locals.

!!! note "Why it works"
    The kernel builds with warnings for missed stack-variable initialization, but
    the documentation notes that warning is *silenced* for anything passed by
    reference to another function — "under the occasionally misguided assumption
    that the function will do the initialization." When that assumption is wrong,
    a struct keeps whatever stale bytes the stack held (leftover pointers,
    secrets, padding holes). If such a struct — or its padding — is later copied
    to userspace, those bytes leak. STRUCTLEAK breaks the precondition that
    *uninitialized struct memory carries attacker-useful residue*: by zeroing the
    whole structure (including padding/holes) at definition, any field or hole the
    code forgets to set reads as `0` rather than as stale kernel data. The
    `__user`-only mode is a cheap, targeted variant aimed precisely at the
    structures most likely to cross the kernel/user boundary, so it prevents
    "some classes of information exposures" at minimal cost.

Variants (coverage levels):

```text
GCC_PLUGIN_STRUCTLEAK_USER       # zero-init structs containing a __user pointer
GCC_PLUGIN_STRUCTLEAK_BYREF      # zero-init structs that may be passed by reference
GCC_PLUGIN_STRUCTLEAK_BYREF_ALL  # broadest: aim to eliminate all such uninit cases
GCC_PLUGIN_STRUCTLEAK_VERBOSE    # emit which variables were instrumented
```

## Walkthrough

Enable the plugin and pick a coverage level in the kernel config:

```text
CONFIG_GCC_PLUGIN_STRUCTLEAK=y
CONFIG_GCC_PLUGIN_STRUCTLEAK_USER=y        # or _BYREF / _BYREF_ALL
CONFIG_GCC_PLUGIN_STRUCTLEAK_VERBOSE=y     # optional build-time reporting
```

??? example "The bug class it closes"
    ```c
    struct layout {
        __u32 a;
        /* 4 bytes of implicit padding here */
        __u64 b;
    };

    long do_ioctl(void __user *arg)
    {
        struct layout out;     /* uninitialized: stale stack bytes */
        out.a = 1;
        out.b = 2;
        /* out.a and out.b are set, but the 4-byte padding hole is NOT.
           copy_to_user leaks 4 bytes of leftover kernel stack data. */
        return copy_to_user(arg, &out, sizeof(out));
    }
    ```
    With STRUCTLEAK the compiler inserts a full zeroing of `out` (covering the
    padding hole) before the assignments, so the copied padding is `0` instead of
    residual kernel memory.

!!! warning "Caveats and lineage"
    - STRUCTLEAK is GCC-only (a plugin). It is the predecessor/relative of the
      compiler-agnostic, whole-stack approach `CONFIG_INIT_STACK_ALL_ZERO`
      (Clang/GCC `-ftrivial-auto-var-init=zero`), which zero-initializes
      *everything* on the stack including padding — see Mitigation.
    - `STRUCTLEAK_USER` only covers structs with a `__user` member, so non-`__user`
      structs that still reach userspace by other paths are not covered by that
      mode; broader modes cost more.
    - It initializes structures; scalar locals and the broader uninitialized-read
      class are better handled by full stack auto-init.

## Detection

Confirm the plugin is compiled in:

```text
grep -E 'GCC_PLUGIN_STRUCTLEAK' /boot/config-$(uname -r)
```

With `..._VERBOSE=y`, the build log reports each instrumented variable, which lets
maintainers see what the plugin touched.

## Mitigation

Residual risk / how to get fuller coverage:

- STRUCTLEAK addresses *structures*; the modern, comprehensive replacement is
  forced initialization of all stack variables
  ([stack-variable-auto-init.md](stack-variable-auto-init.md), i.e.
  `CONFIG_INIT_STACK_ALL_ZERO` / `-ftrivial-auto-var-init`), which subsumes most
  of what STRUCTLEAK does and is compiler-agnostic.
- Pair with stack-erase-on-return
  ([stackleak-stack-erase-on-syscall-return.md](stackleak-stack-erase-on-syscall-return.md))
  to also limit cross-syscall residue, and with heap-init
  ([init-on-alloc.md](init-on-alloc.md) /
  [init-on-free.md](init-on-free.md)) for the heap equivalent.
- Copy-boundary checks ([hardened-usercopy.md](hardened-usercopy.md)) catch
  some over-reads that would otherwise leak. The pointer leaks these prevent also
  defend [kernel-address-space-layout-randomization.md](kernel-address-space-layout-randomization.md).

## References

- Linux kernel docs, "Kernel Self-Protection" (Memory initialization):
  https://docs.kernel.org/security/self-protection.html
- Linux Kernel Driver DataBase, `CONFIG_GCC_PLUGIN_STRUCTLEAK`:
  https://cateee.net/lkddb/web-lkddb/GCC_PLUGIN_STRUCTLEAK.html
