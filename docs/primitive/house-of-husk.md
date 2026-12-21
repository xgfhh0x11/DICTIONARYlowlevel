# House of Husk

> Hijack glibc's `printf` custom-specifier dispatch tables (`__printf_function_table` / `__printf_arginfo_table`) so that any subsequent `printf`-family call with a chosen format character jumps to an attacker function pointer.

## Mechanism

!!! note "Invariant being abused"
    glibc lets programs register handlers for custom `printf` conversion
    characters via `register_printf_function` /
    `__register_printf_specifier`. The registry lives in two libc globals:
    `__printf_function_table` (the output handlers) and
    `__printf_arginfo_table` (the arg-parsing handlers). At the top of
    `vfprintf`/`__vfprintf_internal` a single check decides the dispatch path:

    ```c
    if (__glibc_unlikely (__printf_function_table != NULL
                          || __printf_modifier_table != NULL
                          || __printf_va_arg_table != NULL))
        goto do_positional;          /* slow path -> printf_positional() */
    ```

    Crucially, **a non-NULL value in either table is treated as "a handler is
    registered" with no validation that it points at a real handler table.** On
    the slow path, parsing a conversion character `c` indexes the table *by the
    character itself* and calls through it. So if an attacker writes a fake table
    base into `__printf_arginfo_table` (and a non-NULL into
    `__printf_function_table` to force the slow path), and plants a pointer at the
    `c`-th slot, the next `printf("%c"...)` calls attacker code. No `printf` is
    needed at attack time beyond one the target already performs.

## Walkthrough

Applies broadly to glibc < 2.28 "easily", and with the same surface to modern
releases (writeups confirm 2.35, 2.37, and 2.41 — the `Xprintf_buffer`
refactor did not remove the tables). Prerequisites: a libc leak and an
arbitrary-write-of-a-heap-pointer primitive into libc data.

1. **Pick the delivery write.** House of Husk classically pairs with a
   [large-bin-attack](large-bin-attack.md) (or
   [unsorted-bin-attack](unsorted-bin-attack.md)). Either lets you write a *heap
   address* into a chosen libc global — exactly what is needed, because the
   table base will be a heap chunk you control.

2. **Set `__printf_function_table` non-NULL.** Any non-zero value here forces the
   `do_positional` slow path. It is fine for it to point at junk *as long as the
   chosen specifier is not also handled through it*; the arginfo path is the one
   that fires first during spec parsing.

3. **Point `__printf_arginfo_table` at your fake table.** Use the bin attack to
   overwrite this global with a heap address you control the contents of. The
   table is `pointer-array[spec]`: entry for character `c` lives at index `c`.

4. **Plant the function pointer.** In your heap chunk, place the target pointer
   (one-gadget, ORW stub, ROP pivot, or a backdoor) at the slot for your chosen
   specifier. A common convention places it so that, accounting for chunk
   metadata, the offset for character `c` is `(c - 2) * 8` from the chunk you
   forged — pick a rarely-used conversion like `%X` to avoid clobbering normal
   output.

5. **Trigger.** Any later `printf`/`fprintf`/`snprintf` in the target that emits
   the chosen specifier (or that you can influence to) routes through
   `printf_positional` → `__parse_one_specmb` → your `__printf_arginfo_table[c]`,
   and control transfers to your pointer.

??? example "Approximate slow-path flow"
    ```
    printf("%X", ...)
      -> __vfprintf_internal
         [ __printf_function_table != NULL ] -> goto do_positional
           -> printf_positional()
              -> __parse_one_specmb('%X')
                 -> __printf_arginfo_table[ 'X' ](...)   // attacker pointer
    ```

!!! warning "Footguns"
    - Both tables matter: leaving `__printf_function_table` NULL means the fast
      path is taken and your arginfo table is never consulted.
    - Choose a specifier the program does not legitimately use, or normal
      formatting will route through your table and corrupt output / crash.
    - The slot index is the raw character value; off-by-one in the
      `(c-2)*8`/metadata accounting is the usual cause of a wild call.

## Detection

- A non-NULL `__printf_function_table` / `__printf_arginfo_table` in a process
  that never called `register_printf_function` is highly anomalous.
- Either global pointing into the heap rather than into a registered handler
  table flags the attack.

## Mitigation

- The tables are legitimate glibc state, so they are not "fixed"; defenders rely
  on the *write* primitive being blocked — e.g. glibc 2.30+ large-bin checks and
  the 2.28 unsorted-bin `bck->fd` check raise the bar on the delivery step.
- RELRO does not protect these (they are libc `.bss`, not the target's GOT).
- CFI / pointer-signing on the dispatched call would neutralize the final jump.

## References

- [House of Husk — In Depth Explanation (Maxwell Dulin)](https://maxwelldulin.com/BlogPost?post=3107454976)
- [House of Husk — Axura](https://4xura.com/binex/house-of-husk/)
- [Overview of GLIBC heap exploitation techniques — 0x434b](https://0x434b.dev/overview-of-glibc-heap-exploitation-techniques/)
