# _IO_vtable_check bypass

> Point a forged FILE's vtable at a *legitimate* in-range glibc vtable (or a misaligned slot inside the read-only vtable array) so the glibc 2.24+ vtable range check passes while still redirecting a virtual call.

## Mechanism

!!! note
    glibc 2.24 added FILE vtable verification (RH bug 1372306). Before every virtual
    dispatch, `IO_validate_vtable()` checks that the vtable pointer lies inside the
    read-only `__io_vtables` array; if not, `_IO_vtable_check()` aborts with
    *"Fatal error: glibc detected an invalid stdio handle"*. The crucial weakness is that
    the check enforces **range, not correctness**: any pointer inside `__io_vtables` is
    accepted. An attacker therefore does not point the vtable at the heap (which aborts) —
    they point it at a real glibc vtable such as `_IO_str_jumps` or `_IO_wfile_jumps`, or
    at a deliberately *misaligned* offset inside the array so a different in-range function
    pointer is invoked. This is the enabling step for every modern FSOP "House of *" chain.

## Walkthrough

The check (glibc `libio/libioP.h`):

```c
static inline const struct _IO_jump_t *
IO_validate_vtable (const struct _IO_jump_t *vtable) {
  uintptr_t ptr    = (uintptr_t) vtable;
  uintptr_t offset = ptr - (uintptr_t) &__io_vtables;
  if (__glibc_unlikely (offset >= IO_VTABLES_LEN))   /* range check only */
    _IO_vtable_check ();
  return vtable;
}
```

`__io_vtables` is a contiguous array of all libc vtables, indexed by macros such as
`IO_STR_JUMPS`, `IO_WSTR_JUMPS`, `IO_FILE_JUMPS`, `IO_WFILE_JUMPS`, `IO_COOKIE_JUMPS`,
`IO_PROC_JUMPS`, `IO_MEM_JUMPS`, `IO_WMEM_JUMPS`. Bypass recipes:

1. **Reuse a legitimate vtable.** Set `fp->vtable = &_IO_str_jumps` (in range) and craft
   the FILE so the triggered slot (`__overflow` → `_IO_str_overflow`) calls an
   attacker-controlled function pointer it dereferences (see
   [io-str-overflow.md](io-str-overflow.md)).
2. **Misalign within the array.** Set the vtable a few bytes before/after a real entry so
   the offset of the *desired* slot lands on a different, attacker-useful in-range
   function pointer.
3. **Use a vtable whose target dereferences a secondary, unchecked vtable**
   (`_IO_wfile_jumps` → `_wide_data->_wide_vtable`), which the range check never touches —
   the House of Apple 2 path (see [io-wfile-jumps.md](io-wfile-jumps.md)).

!!! warning
    `_IO_vtable_check` still allows genuinely foreign vtables in narrow cases: a non-base
    namespace (`dlopen`-loaded DSO whose `l_ns != LM_ID_BASE`) or when
    `IO_accept_foreign_vtables` (a mangled flag) is set. These are not generally reachable
    by an attacker without a separate primitive.

## Detection

- Aborts logged as the "invalid stdio handle" fatal error when a bypass is *miscomputed*.
- CFI on indirect calls through FILE vtables; RELRO does not cover `__io_vtables`
  (already read-only) but covers adjacent GOT targets.

## Mitigation

- The range check itself is the mitigation against arbitrary heap vtables; defeating it
  requires the in-range reuse above.
- Pointer-mangling of secondary structures (e.g. `_IO_cookie` callbacks) and
  `_FORTIFY_SOURCE` reduce the set of usable in-range slots.

## References

- [glibc libio/libioP.h (IO_validate_vtable)](https://raw.githubusercontent.com/bminor/glibc/master/libio/libioP.h)
- [Use of IO_FILE Under Glibc 2.24 — CTF Wiki](https://ctf-wiki.mahaloz.re/pwn/linux/io_file/exploit-in-libc2.24/)
- [angry-FSROP: Bypassing vtable Check in glibc — kylebot](https://blog.kylebot.net/2022/10/22/angry-FSROP/)
- [glibc: Implement libio vtable verification — RH Bugzilla 1372306](https://bugzilla.redhat.com/show_bug.cgi?id=1372306)
