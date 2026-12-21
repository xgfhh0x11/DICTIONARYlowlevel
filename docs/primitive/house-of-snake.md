# House of Snake

> A wide-data FSOP technique that enters the IO dispatch at `_IO_wfile_seekoff`, driving `_IO_switch_to_wget_mode` → `_IO_WOVERFLOW` so the attacker-controlled `_wide_vtable` is called (same wide-data primitive as House of Apple 2, via the seekoff path).

## Mechanism

!!! note
    House of Snake belongs to the modern wide-character FSOP family. Instead of
    entering through `_IO_wfile_overflow` (House of Apple 2), it reaches the
    wide-data call via `_IO_wfile_seekoff`, which invokes `_IO_switch_to_wget_mode`
    and ultimately `_IO_WOVERFLOW` on the wide data. As with the rest of the family,
    the *primary* vtable used is a legitimate in-range table (so it passes
    `_IO_vtable_check`), while the resulting call through `_wide_data->_wide_vtable`
    is **not** range-checked — that secondary dispatch is the boundary that is
    crossed. The seekoff entry point is the same one popularised by House of Cat and
    kylebot's angry-FSROP research; choosing it can satisfy trigger conditions that
    the plain overflow path does not.

## Walkthrough

Conceptual recipe (wide-data seekoff family):

1. Leak libc; obtain an arbitrary write or a largebin-attack write primitive.
2. Forge a FILE whose effective dispatched slot lands on `_IO_wfile_seekoff` (often
   via a shifted vtable base still inside the validated range,
   [io-vtable-check-bypass.md](io-vtable-check-bypass.md)).
3. Shape fields so `_IO_wfile_seekoff` enters `_IO_switch_to_wget_mode`, which calls
   `_IO_WOVERFLOW` on the wide data.
4. Control `_wide_data`/`_wide_vtable` so the resulting call lands on
   `system`/`setcontext`.
5. Place the fake FILE in the IO chain (largebin attack on `stderr`/`_IO_list_all`)
   and trigger via `exit`/`__malloc_assert`
   ([fsop-via-io-list-all-io-flush-all-lockp.md](fsop-via-io-list-all-io-flush-all-lockp.md)).

!!! warning
    Slot offsets and the seekoff path differ across glibc; verify per target. The
    technique name appears in public course indexes, but a standalone deep-dive is
    less accessible than House of Apple 2 / House of Cat — the underlying
    `_IO_wfile_seekoff` mechanism is the documented part.

## Detection

- Wide streams whose vtable base is shifted/unusual inside `__libc_IO_vtables`.
- `_wide_vtable` pointing outside `__libc_IO_vtables`; indirect calls from
  `_IO_switch_to_wget_mode`/`_IO_WOVERFLOW` to non-allocator addresses.
- FILE-chain / largebin writes preceding teardown.

## Mitigation

- Extend validation to the wide `_wide_vtable`; CFI over wide-data dispatch.
- Largebin/`_IO_list_all` integrity hardening (safe-linking-style).
- ASLR and info-leak prevention.

## References

- [House Of Cat — 原理 (_IO_wfile_seekoff → _IO_switch_to_wget_mode → _IO_WOVERFLOW), ywhkkx](https://ywhkkx.github.io/2022/08/08/House%20Of%20Cat-%E5%8E%9F%E7%90%86/)
