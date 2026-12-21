# exit handler hijack via PTR_MANGLE bypass

> Forge an encrypted entry in glibc's `__exit_funcs` list so `__run_exit_handlers` calls attacker code, defeating the PTR_MANGLE pointer guard via a leak or a zero/known guard.

## Mechanism

!!! note
    Functions registered with `atexit`/`__cxa_atexit` are stored in
    `exit_function_list` nodes — the head is `__exit_funcs`, and an *initial*
    block lives in libc's writable data/`.bss`, each node holding up to 32 entries.
    Each stored function pointer is protected by **PTR_MANGLE**: at registration the
    pointer is rotated and XORed with the per-thread *pointer guard* stored at
    `fs:0x30` (`rol reg,0x11 ; xor reg,fs:0x30` style); at `exit()` time
    `__run_exit_handlers` walks the list in reverse and demangles each entry
    (`ror reg,0x11 ; xor reg,fs:0x30`) before `call`-ing it. The security boundary
    is the secrecy of that guard. If the attacker can **leak the guard** (or it is
    zero — the static-link bug CVE-2013-4788), they can compute a valid ciphertext
    for *any* target address, so a single arbitrary write into the exit-function
    block converts into controlled code execution at process teardown. The related
    "House of Banana" variant forges a whole fake node and redirects `__exit_funcs`
    at it rather than editing an existing entry.

## Walkthrough

Conceptual mangle/demangle relationship (x86-64):

```
encoded = rol(target ^ pointer_guard, 0x11)      /* registration */
target  = ror(encoded, 0x11) ^ pointer_guard      /* __run_exit_handlers */
```

High-level steps drawn from public writeups:

1. Locate `__exit_funcs` (unexported) — e.g. via a libc leak, or by reading the
   RIP-relative `lea` inside `__cxa_atexit`.
2. Recover the guard from a known mangled/plaintext pair (e.g. the initial
   `_dl_fini` handler): `guard = ror(encoded, 0x11) ^ known_addr`.
3. Re-mangle the desired target: `encoded = rol(target ^ guard, 0x11)`; set the
   entry's flavour (`ef_cxa`/`ef_on`) and argument fields appropriately.
4. Overwrite an existing handler entry with your forged value (or House-of-Banana
   style, point `__exit_funcs` at a fully controlled fake node).
5. Reach `exit()`/return from `main` to fire `__run_exit_handlers`.

!!! warning
    Offsets of `__exit_funcs`, the initial block, and `fs:0x30` vary by glibc and
    architecture; verify against the target libc. Modern glibc (2.34+) removed the
    malloc/free hooks often used to *reach* exit, but the exit-handler path itself
    remains.

## Detection

- Indirect call from `__run_exit_handlers` landing outside `.text`/PLT.
- Exit-function entries whose demangled target does not point into a loaded
  module's code, or `__exit_funcs` pointing into the heap.
- Writes to the `.bss`/data initial exit block or to TCB `fs:0x30` at runtime.

## Mitigation

- Ensure the pointer guard is randomised (the zero-guard static path was fixed in
  CVE-2013-4788); never ship a build with a predictable guard.
- ASLR plus aggressive info-leak prevention raise the cost of recovering the guard.
- CFI / `-fcf-protection` on the exit-handler indirect call; later glibc work moves
  toward protecting these structures.

## References

- [Notes on abusing exit handlers, bypassing pointer mangling and glibc ptmalloc hooks — binholic](https://m101.github.io/binholic/2017/05/20/notes-on-abusing-exit-handlers.html)
- [CVE-2013-4788 — eglibc PTR_MANGLE zero-guard (hmarco)](https://hmarco.org/bugs/CVE-2013-4788.html)
