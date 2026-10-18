# FORTIFY_SOURCE

> glibc+compiler hardening (`-D_FORTIFY_SOURCE=1/2/3`) that rewrites unbounded libc calls into bounds-aware `__*_chk` variants which abort on detected overflow.

## Mechanism

!!! note
    With the flag set and optimization on, the compiler replaces calls like
    `memcpy`/`strcpy`/`sprintf` with `__memcpy_chk`/`__strcpy_chk`/`__sprintf_chk`,
    passing an extra argument: the compiler's estimate of the destination object
    size from `__builtin_object_size(dest, type)`. The `_chk` function compares
    the requested length against the known size and calls `__chk_fail()` (which
    `abort()`s) on overrun. Because the check leans on the compiler's view of the
    object, the call must typically be inlinable for the size to resolve, and
    optimization (`-O1`+) is required — there is no fortification at `-O0`.

Level 3 (GCC 12+, Clang) swaps in `__builtin_dynamic_object_size`, emitting a
runtime size expression so heap/dynamically-sized buffers can also be checked.

## Walkthrough

```sh
gcc -O2 -D_FORTIFY_SOURCE=2 overflow.c -o overflow
```

For `char a[3]; strcpy(a, longstring);` the compiler emits
`__strcpy_chk(a, longstring, 3)`; at runtime an overrun aborts:

```text
*** buffer overflow detected ***: terminated
Aborted (core dumped)
```

Level differences:

- `=1` uses `__builtin_object_size(a, 0)` — loose, whole-allocation view.
- `=2` uses the stricter `__builtin_object_size(a, 1)`: for
  `strcpy(&g.b.a[1], b)`, level 1 yields size `11` (full struct) while level 2
  yields `3` (innermost field only). `=2` also flags `%n` in a writable format
  string: `*** %n in writable segment detected ***`.
- `=3` uses `__builtin_dynamic_object_size`, so `malloc(n)` buffers can be
  checked at runtime.

## Detection

The runtime `abort()` with `*** buffer overflow detected ***` (or `*** %n in
writable segment detected ***`) is the observable trace.

## Mitigation

!!! warning
    Coverage is limited to cases where the object size is *known to the
    compiler*. If the size is opaque — many heap pointers at `=1/=2`, pointers
    across non-inlined boundaries, or sizes the optimizer can't fold —
    `__builtin_object_size` returns `(size_t)-1` and the call degrades to the
    *unchecked* libc function, so the overflow is not caught.

It only fortifies libc functions glibc provides `_chk` wrappers for; direct
buffer writes, custom copy loops, and `read()`-into-buffer are not covered. See
FORTIFY_SOURCE against canary leaks and
[hardened usercopy](hardened-usercopy.md) for the kernel analogue.

## References

- [_FORTIFY_SOURCE — MaskRay](https://maskray.me/blog/2022-11-06-fortify-source)
- [How to improve application security using _FORTIFY_SOURCE=3 — Red Hat Developer](https://developers.redhat.com/articles/2023/02/06/how-improve-application-security-using-fortifysource3)
