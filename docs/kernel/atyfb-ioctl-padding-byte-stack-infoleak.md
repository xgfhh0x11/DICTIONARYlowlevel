# atyfb_ioctl padding-byte stack infoleak

> The `atyfb` framebuffer ioctl copies a stack `struct atyclk` to userspace without zeroing its compiler-inserted padding, leaking uninitialized kernel stack bytes.

## Mechanism

!!! note
    Compilers insert padding between struct members for alignment; per the C standard those
    padding bytes have unspecified values and in practice retain prior stack contents,
    since a new stack frame is created by simply moving the stack pointer. Even when every
    **named** field is initialized, the padding is not — so
    `copy_to_user(dst, &s, sizeof(s))` (a `memcpy`) copies the padding out, disclosing
    kernel stack memory. In `atyfb_ioctl()`
    (`drivers/video/fbdev/aty/atyfb_base.c`), a stack `struct atyclk` is filled and copied
    to userspace, but the padding bytes after `vclk_post_div` are left uninitialized.

## Walkthrough

The general bug shape, with a struct that has interior padding:

```c
struct test { int a; char b; int c; };   /* 3 padding bytes between b and c */

struct test arg = { .a = 1, .b = 2, .c = 3 };
copy_to_user(usr_buf, &arg, sizeof(arg));  /* leaks the 3 uninitialized padding bytes */
```

For `atyfb`, an attacker issues the framebuffer clock ioctl on the device, receives the
`struct atyclk`, and reads the padding bytes — repeating to harvest stack contents (which
may contain saved registers or kernel pointers, defeating KASLR).

The fix adds a zeroing memset in the `M64_HAS(INTEGRATED)` path of `atyfb_ioctl()` before
the struct is populated and copied out:

```c
memset(&clk, 0, sizeof(struct atyclk));
```

!!! warning
    `memset`-ing only the named fields is **not** enough — designated-initializer syntax
    (`{ .a = 1 }`) zero-fills unmentioned members but is not guaranteed to zero interior
    **padding**. Always `memset(&s, 0, sizeof(s))` the whole object first.

## Detection

Tooling that catches this class: **Valgrind** (uninitialized memory crossing a write
boundary), **MemorySanitizer** (LLVM/Clang), and the GCC **STRUCTLEAK** plugin used by the
kernel via `CONFIG_GCC_PLUGIN_STRUCTLEAK*` to auto-zero struct padding/members.

## Mitigation

- Zero the whole struct before populating: `memset(&s, 0, sizeof(s)); s.field = ...;`.
- Build with `CONFIG_GCC_PLUGIN_STRUCTLEAK_BYREF_ALL` to auto-initialize stack structs.
- The related CVE-2010-3881 and SEI CERT rule **DCL39-C** document the same disclosure
  class.

## References

- [atyfb_ioctl() stack infoleak patch (LKML)](https://lkml.rescloud.iu.edu/1708.0/02664.html)
- [Padding the struct: how a compiler optimization can disclose stack memory (NCC Group)](https://www.nccgroup.com/us/research-blog/padding-the-struct-how-a-compiler-optimization-can-disclose-stack-memory/)
