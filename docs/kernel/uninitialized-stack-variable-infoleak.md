# Uninitialized stack variable infoleak

> A kernel function copies an on-stack local (or struct padding) to userspace without initializing it, disclosing residual bytes — often kernel pointers or a stack canary — left by a prior call frame.

## Mechanism

The kernel stack is reused across calls. When a syscall handler declares a local variable or struct and copies it to userspace via `copy_to_user()`/`put_user()` along a path that does not write every byte, the unwritten bytes still hold whatever the *previous* function left there.

!!! note
    Two flavors of the same invariant — "never copy out memory you did not fully initialize":

    - **Unwritten locals / error paths**: a field is filled only on success, but the struct is copied out unconditionally (or on an early `return`/`goto`).
    - **Struct padding holes**: the compiler inserts alignment padding between fields. `memcpy`/field-by-field copies never touch the hole, so the hole leaks stale stack bytes even when every named field is set.

    The disclosure is "free" data, but its *value* depends on what the prior frame deposited. The WOOT'20 result (Cho et al.) is that this is not low-risk: with **targeted stack-spraying** an attacker first calls a syscall whose deep call chain deposits a *kernel function pointer* or *kernel-stack pointer* into exactly the stack slot the vulnerable function later reads uninitialized — converting a "junk bytes" leak into a reliable KASLR-defeating kernel-pointer leak.

Canonical examples: VMware DRM `vmw_gb_surface_define_ioctl` (uninitialized `backup_handle`), Xen blkif `make_response` padding (XSA-216), and many compat-ioctl handlers (see [cciss_ioctl32_passthru](cciss-ioctl32-passthru-stack-infoleak.md), [atyfb ioctl padding](atyfb-ioctl-padding-byte-stack-infoleak.md)).

## Walkthrough

A minimal vulnerable handler and the attacker workflow:

```c
struct leak { u32 a; /* 4 bytes padding here */ u64 b; };

long vuln_ioctl(unsigned long uarg) {
    struct leak out;          // NOT zeroed
    out.a = 0x1337;           // 'a' set; padding + 'b' may stay stale
    return copy_to_user((void __user *)uarg, &out, sizeof(out));
}
```

1. **Prime the stack (targeted spray).** Call an unrelated syscall whose call chain is deep enough to overlap the same stack region and leaves a kernel pointer there. The choice of "priming" syscall is what makes the leak deterministic rather than random.

2. **Trigger the leak.** Immediately invoke the vulnerable handler from the *same thread* (no intervening deep call that would re-stomp the slot):

```c
struct leak out;
ioctl(fd, VULN_CMD, &out);
printf("padding/uninit = %#llx\n", out.b);   // stale kernel pointer
```

3. **Defeat KASLR.** Mask the leaked value to the known low bits of a kernel symbol and subtract the symbol's static offset to recover the KASLR slide:

```c
unsigned long kbase = out.b - KNOWN_SYM_STATIC_OFFSET;
```

??? example "Expected output"
    ```
    padding/uninit = 0xffffffff8108c4a0
    [*] leaked kernel text pointer, KASLR slide = 0x1e000000
    ```

The same pattern yields a stack canary when the leaked slot aliases a saved-canary location, enabling stack-smash exploitation downstream.

## Detection

- Compile-time: `-Wuninitialized`, `-Wmaybe-uninitialized`, and the kernel's stack-init hardening (`CONFIG_INIT_STACK_ALL_ZERO`, `CONFIG_INIT_STACK_ALL_PATTERN`) zero/poison locals so leaks surface as zeros/poison rather than secrets.
- Dynamic: KMSAN (`CONFIG_KMSAN`) tracks uninitialized memory and reports copies of poisoned bytes to userspace; syzbot runs it continuously.
- Multi-variant execution (kMVX) and stack-leak detectors flag structs copied out with unwritten holes.

## Mitigation

- `memset(&out, 0, sizeof(out))` before populating, or use designated-initializer `= {0}` / `= {}`.
- `CONFIG_INIT_STACK_ALL_ZERO=y` (default-on in modern hardened builds) auto-zeroes stack locals, neutralizing the whole class including padding.
- `CONFIG_GCC_PLUGIN_STRUCTLEAK` / `__user`-copy padding-clearing helpers; `kptr_restrict` and KASLR raise the value of any residual leak.

## References

- [Exploiting Uses of Uninitialized Stack Variables in Linux Kernels to Leak Kernel Pointers — Cho et al., USENIX WOOT '20](https://www.usenix.org/conference/woot20/presentation/cho)
- [WOOT '20 paper PDF (sefcom.asu.edu)](https://sefcom.asu.edu/publications/leak-kptr-woot20.pdf)
- [leak-kptr exploitation toolkit (sefcom)](https://github.com/sefcom/leak-kptr)
