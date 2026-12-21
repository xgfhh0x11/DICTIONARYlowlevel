# House of Kiwi

> Force a malloc assertion failure so the abort path drives stderr's FILE vtable into an FSOP chain, turning `__malloc_assert` into controlled code execution.

## Mechanism

!!! note "Invariant abused: the assert/abort path performs FILE I/O on a corruptible stream"
    When ptmalloc detects an impossible invariant it does not silently bail — it
    calls `__malloc_assert`, which formats a diagnostic and flushes it through
    glibc's standard I/O. The relevant `sysmalloc` assertion is:

    ```c
    assert ((old_top == initial_top (av) && old_size == 0) ||
            ((unsigned long) (old_size) >= MINSIZE &&
             prev_inuse (old_top) &&
             ((unsigned long) old_end & (pagesize - 1)) == 0));
    ```

    On failure `__malloc_assert` runs:

    ```c
    __fxprintf (NULL, "...Assertion `%s' failed.\n", ...);
    fflush (stderr);
    ```

    Both `__fxprintf` (via `_IO_file_xsputn`) and `fflush(stderr)` (via the sync
    slot) dispatch through `stderr`'s vtable / the `_IO_helper_jumps` table. On
    glibc versions where those tables are writable, an attacker who can perform a
    few arbitrary writes redirects the dispatched function pointer into a
    `setcontext`-style gadget. The key point: this is reachable **even when normal
    exploitation paths are gone** — no `__malloc_hook`/`__free_hook` needed — and
    it fires the instant a corruption check trips, so the attacker controls the
    failure itself.

## Walkthrough

Target: glibc roughly **2.29 – 2.34 (early)**. It stops working at
`glibc-2.34-0ubuntu3.2`, where the I/O vtable region is made read-only and the
write-anywhere into the jump tables fails. Requires: a heap-overflow/corruption
ability to trip the assert, plus a small number of arbitrary-write primitives.

1. **Pick an assert trigger.** Either path forces `sysmalloc` into the failing
   assertion on the next large allocation:
   - **sysmalloc / top-chunk method:** shrink the top chunk size below `MINSIZE`
     (0x20) **or** clear its `prev_inuse` bit, then request an allocation large
     enough to push `sysmalloc` to extend the top — the assert above fails.
   - **largebin method:** corrupt the `NON_MAIN_ARENA` flag in a largebin chunk's
     backward pointer so a later insertion violates an internal invariant.

2. **Prepare the FSOP targets.** Using the arbitrary writes, set up the dispatch
   so the I/O path lands in a stack-pivot gadget. In the canonical template:
   - `_IO_file_sync` (the slot reached by `fflush(stderr)`) → `setcontext+61`.
   - `_IO_helper_jumps + 0xA0` → value loaded into `rsp` (ROP chain / pivot).
   - `_IO_helper_jumps + 0xA8` → value loaded for the next instruction pointer.

   The `setcontext+61` gadget effectively does `mov rsp, [rdx+0xa0]; ... [rdx+0xa8]`,
   so controlling `rdx` (which points into the controlled I/O state on this path)
   plus those two slots yields a stack pivot into a ROP chain.

   !!! warning "Footgun: rdx must point at controlled memory"
       `setcontext` reads the new context from `[rdx + ...]`. The whole chain only
       works because, on the assert path, `rdx` lands on attacker-influenced I/O
       state. If your glibc build's flow leaves `rdx` elsewhere, the offsets and
       gadget choice must be re-derived for that exact libc.

3. **Trigger.** Make the allocation that forces the assert. `__malloc_assert`
   runs, `__fxprintf`/`fflush(stderr)` dispatch through the doctored vtable/jump
   table, the pivot gadget executes, and control transfers to the ROP chain.

   ??? example "Conceptual call chain"
       ```text
       malloc(large)  ->  sysmalloc  ->  assert(...) fails
                      ->  __malloc_assert
                      ->  __fxprintf(NULL, ...)  ->  _IO_file_xsputn (stderr vtable)
                      ->  fflush(stderr)         ->  sync slot  ->  setcontext+61
                      ->  rsp = [rdx+0xa0]  ->  ROP
       ```

## Detection

- An abort/assert that immediately leads to attacker-controlled flow is
  observable: a crash in `__malloc_assert` followed by execution outside libtext
  is a red flag.
- Integrity-checking the `_IO_helper_jumps` / stderr vtable pointers before I/O
  dispatch detects the tamper.

## Mitigation

- glibc 2.34 hardened the malloc error path and the I/O vtable region; from
  `glibc-2.34-0ubuntu3.2` the jump tables are not writable, breaking the
  technique.
- `_IO_vtable_check` (vtable pointer must lie in the legal `__libc_IO_vtables`
  range) already constrains naive vtable swaps; House of Kiwi instead targets the
  *contents* of the legitimate helper-jump table on builds where it is writable.

## References

- [House Of Kiwi 原理 — ywhkkx](https://ywhkkx.github.io/2022/08/04/House%20Of%20Kiwi-%E5%8E%9F%E7%90%86/)
- [House of Kiwi — Axura](https://4xura.com/binex/heap/house-of-kiwi/)
