# wide vtable bypass (_IO_wfile_jumps)

> After glibc began validating the main FILE vtable, attackers pivot through the *wide-character* code path (`_IO_wfile_jumps`), whose nested `_wide_data->_wide_vtable` pointer is **not** subjected to the same `_IO_vtable_check` — the basis of House of Apple 2.

## Mechanism

!!! note "Invariant abused: vtable validation guards only the primary FILE vtable, not the wide vtable it can reach"
    glibc hardened FILE-stream exploitation by adding `_IO_vtable_check()`:
    before dispatching through `fp->vtable`, glibc verifies the pointer lands
    inside the known, read-only `__libc_IO_vtables` region. This blocks naive
    `vtable-hijacking` that aimed `fp->vtable` at an arbitrary fake table.

    The gap is structural. `_IO_wfile_jumps` is a *legitimate, in-range* vtable
    used for wide (`wchar_t`) streams, so pointing `fp->vtable` at it passes
    `_IO_vtable_check`. But the wide path then dispatches through a **second**,
    nested vtable: `fp->_wide_data->_wide_vtable`. That pointer is read out of an
    attacker-influenced `_IO_wide_data` structure and is **not** revalidated the
    way the primary vtable is. Conceptually:

    ```c
    /* primary dispatch — validated */
    _IO_vtable_check();           /* fp->vtable must be in libc range */
    _IO_wfile_overflow(fp, ...);  /* a legitimate in-range slot       */
      -> _IO_wdoallocbuf(fp);
         -> _IO_WDOALLOCATE(fp);  /* == fp->_wide_data->_wide_vtable->doallocate */
            /* ^ wide vtable pointer NOT checked -> attacker-controlled call */
    ```

    So the attacker satisfies the check by choosing a *real* libc vtable for the
    primary pointer, then smuggles control through the unvalidated wide vtable
    a few calls deeper. This is the core idea of **House of Apple 2**.

## Walkthrough

High-level reproduction following the public House of Apple writeups. Assumes an
arbitrary write over a FILE structure (a forged `_IO_FILE_plus`, or `stderr` /
an `_IO_list_all` entry reached via FSOP).

1. **Point the primary vtable at the wide jump table.** Set `fp->vtable` to the
   address of `_IO_wfile_jumps` (in libc, so `_IO_vtable_check` is satisfied).
   Choose the offset so that the triggering operation lands on
   `_IO_wfile_overflow`.

2. **Aim the wide-data pointer at controlled memory.** Set `fp->_wide_data`
   (offset within `_IO_FILE`) to attacker-controlled memory, and within that
   fake `_IO_wide_data` set `_wide_vtable` to a fake table whose `doallocate`
   slot (`_IO_WDOALLOCATE` target) holds the desired function pointer (e.g.
   `system`, or `setcontext+61` for a register-controlling pivot).

3. **Force the allocation path.** Arrange the FILE flags/buffer fields so that
   the overflow handler must allocate a wide buffer:
   `_IO_wfile_overflow -> _IO_wdoallocbuf -> _IO_WDOALLOCATE`, which calls
   `_wide_data->_wide_vtable->doallocate(fp)` — an unchecked, attacker-chosen
   call with `fp` as the first argument.

```text
trigger flush/overflow
  -> fp->vtable (=_IO_wfile_jumps, IN RANGE, passes check)
     -> _IO_wfile_overflow -> _IO_wdoallocbuf -> _IO_WDOALLOCATE
        -> fp->_wide_data->_wide_vtable->doallocate(fp)   // NOT validated
```

??? example "Relationship to other FILE techniques"
    The same unvalidated wide-vtable observation underpins a family of
    "house of …" FILE attacks. Because the first argument is `fp`, pairing the
    final call with [setcontext](setcontext-magic-gadget-pivot.md)
    or a [stack pivot](stack-pivoting.md) converts the single
    controlled call into full code execution. See
    [`io-vtable-check-bypass`](io-vtable-check-bypass.md) and
    [`house-of-apple-2`](house-of-apple-2.md).

## Detection

- **Vtable integrity at runtime:** a FILE object whose `vtable` is
  `_IO_wfile_jumps` but whose `_wide_data` / `_wide_vtable` points outside libc
  (into heap/bss) is anomalous; tooling that walks `_IO_list_all` and validates
  both vtable layers catches it.
- **Crash signatures:** faults inside `_IO_wdoallocbuf` / `_IO_wfile_overflow`
  with a call target outside libc, or `__libc_message` aborts, indicate wide-path
  abuse. Capture in cores/EDR backtraces.
- **Precursor write:** monitoring writes to `stderr`/FILE structures or to
  `_IO_list_all` (the FSOP entry point) flags the setup stage.
- CI: ASan/heap-debug builds catch the underlying overwrite of the FILE object.

## Mitigation

- The structural fix is to extend validation to the wide vtable; defenders
  should track glibc releases that harden `_IO_wfile_*` paths and keep glibc
  current.
- Removing reachable corruptible FILE pointers (avoid leaving freed/UAF FILE
  objects; fix the arbitrary write) eliminates the entry condition.
- Generic hardening — CET/shadow stack, ASan/MTE in testing,
  `-D_FORTIFY_SOURCE=2` — raises cost and catches the precursor corruption.
- Defense-in-depth: pointer-integrity / CFI schemes that check *every* indirect
  call (not just the primary vtable) close the asymmetry this technique relies on.

## References

- [关于 House of Apple 的学习总结 — ZIKH26 (House of Apple 2, _IO_wfile_jumps / _wide_vtable)](https://zikh26.github.io/posts/19609dd.html)
- [glibc libio — wfileops.c / libioP.h (_IO_wfile_jumps, _IO_WDOALLOCATE)](https://github.com/bminor/glibc/blob/glibc-2.35/libio/wfileops.c)
- [CTF-Wiki — IO FILE exploitation](https://ctf-wiki.org/pwn/linux/user-mode/io-file/introduction/)
