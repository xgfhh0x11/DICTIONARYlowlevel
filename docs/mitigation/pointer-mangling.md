# Pointer mangling (glibc PTR_MANGLE)

> glibc scrambles sensitive stored function pointers (longjmp targets, atexit/exit handlers, TLS destructors) with `PTR_MANGLE` — XOR against a per-process random `pointer_guard` in the TCB then a bit-rotate — so an attacker who overwrites the pointer cannot supply a usable address without first leaking the guard.

## Mechanism

!!! note "Why it works"
    Several glibc structures store **raw function pointers** that are later called
    indirectly: the `jmp_buf` saved by `setjmp`/restored by `longjmp`, the exit
    handler list (`__exit_funcs`, from `atexit`/`on_exit`), and the per-thread
    destructor list (`tls_dtor_list`, run by `__call_tls_dtors`). If an attacker
    can corrupt one of these pointers (a heap overflow into `jmp_buf`, a UAF on the
    exit-handler list), they redirect control on the next `longjmp`/exit.

    Pointer mangling closes the *value-forgery* path. Before a pointer is stored,
    glibc applies `PTR_MANGLE`: **XOR** the pointer with a secret per-process
    64-bit `pointer_guard`, then **rotate-left** by a fixed amount. Before use it
    applies the inverse `PTR_DEMANGLE`: rotate-right then XOR. The secret lives in
    the **Thread Control Block** — `tcbhead_t.pointer_guard` at `%fs:0x30` on
    x86-64 — randomized at process start.

    The invariant: a stored function pointer on the heap/data segment is **not**
    the real address but `rol(addr XOR guard, n)`. An attacker who overwrites the
    stored value with a desired target `T` has actually installed `T`, but
    `PTR_DEMANGLE` will compute `ror(T, n) XOR guard` and jump there — a value the
    attacker cannot control without knowing `guard`. So mangling reduces "overwrite
    a pointer" to "first leak the per-process guard."

## Walkthrough

**1. The x86-64 macros.** glibc's `sysdep.h` defines them as a XOR against the
TCB guard plus a rotate by `2*LP_SIZE+1` = `0x11` (17) bits:

```asm
# PTR_MANGLE: store side
    xor    %fs:0x30, %reg        # XOR with tcbhead_t.pointer_guard
    rol    $0x11,    %reg        # rotate left 17

# PTR_DEMANGLE: use side (exact inverse)
    ror    $0x11,    %reg        # rotate right 17
    xor    %fs:0x30, %reg        # XOR with pointer_guard
```

**2. What it protects.** The three pointer classes that route through these
macros:

| Structure        | Set by                | Demangled & called by      |
|------------------|-----------------------|----------------------------|
| `jmp_buf`        | `setjmp`/`sigsetjmp`  | `longjmp`                  |
| `__exit_funcs`   | `atexit` / `on_exit`  | `__run_exit_handlers`      |
| `tls_dtor_list`  | `__cxa_thread_atexit` | `__call_tls_dtors`         |

**3. The whole defense rests on guard secrecy.** If an attacker leaks a single
*mangled* pointer whose plaintext target they know (e.g. a known exit-handler),
they recover the guard algebraically and can mangle arbitrary targets of their
own:

```c
/* leaked = rol(known_fn XOR guard, 0x11)  ->  solve for guard */
guard = ror(leaked, 0x11) ^ known_fn;

/* now forge any pointer the demangler will accept */
forged = rol(target_fn ^ guard, 0x11);
```

!!! warning "Static-link guard-of-zero (CVE-2013-4788)"
    Historically the pointer guard was **not** randomized for **statically
    linked** executables — it stayed zero — so mangling collapsed to a pure
    rotate the attacker could undo offline. This affected glibc/eglibc roughly
    2.4–2.17. Dynamically linked binaries were not affected. Always confirm the
    guard is actually random on the target.

## Detection

Mangling is transparent at runtime; there is nothing to "detect" defensively.
For exploit analysis, a stored function pointer that does not equal any plausible
code address but whose `ror(x,0x11) XOR guard` *does* land on a real function is
the fingerprint of a mangled pointer.

## Mitigation

(*Residual risk / bypass.*) Mangling is an **obfuscation keyed on a secret**, not
an integrity check: it adds no authentication tag. Any
pointer/info leak of the
guard, or of one mangled pointer with a known plaintext, fully defeats it (the
algebra above). It also does nothing against **data-only** abuse of the same
structures — e.g. corrupting the *count* or *type* fields of `__exit_funcs`, or
hijacking the list pointer rather than a mangled entry. See
run-exit-handlers-abuse and
tls-dtor-list-hijack. Hardware
pointer-integrity schemes such as
[ARM Pointer Authentication](arm-pointer-authentication.md) replace the keyed-XOR
with a cryptographic MAC that resists value forgery even after a target leak.

## References

- m101 / binholic. *Notes on abusing exit handlers, bypassing pointer mangling and glibc ptmalloc hooks.* —
  <https://m101.github.io/binholic/2017/05/20/notes-on-abusing-exit-handlers.html>
- Marco-Gisbert, Ripoll. *CVE-2013-4788: glibc PTR_MANGLE weakness in static binaries.* —
  <https://hmarco.org/bugs/CVE-2013-4788.html>
