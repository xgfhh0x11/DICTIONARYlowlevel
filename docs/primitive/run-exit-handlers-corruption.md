# __run_exit_handlers corruption

> Forge or overwrite glibc's `__exit_funcs` list so that normal program exit calls an attacker-controlled (mangled) function pointer.

## Mechanism

!!! note
    glibc registers process-exit destructors (`atexit`, `__cxa_atexit`, DSO finalizers)
    into a singly-linked list of `struct exit_function_list` blocks whose head is the
    global symbol `__exit_funcs`. On normal termination, `exit()` calls
    `__run_exit_handlers()` (also reached via `__cxa_finalize` on `dlclose`), which walks
    this list. For each `exit_function` of flavor `ef_cxa`, it reads the stored function
    pointer, applies `PTR_DEMANGLE` to it, and **calls it** with `func.cxa.arg`. The
    invariant the attacker breaks: the list head and the entries are writable libc data,
    and the only integrity protection on the pointer is the pointer-guard mangling
    (`PTR_DEMANGLE` = ROR of XOR with the TLS cookie at `fs:0x30`). Control `__exit_funcs`
    (or an entry) and you control a call at exit.

## Walkthrough

The relevant glibc structures (`stdlib/exit.h`):

```c
struct exit_function {
  long int flavor;          /* ef_free=0, ef_us=1, ef_on=2, ef_at=3, ef_cxa=4 */
  union {
    void (*at)(void);
    struct { void (*fn)(int, void*); void *arg; } on;
    struct { void (*fn)(void*, int); void *arg; void *dso_handle; } cxa;
  } func;
};
struct exit_function_list {
  struct exit_function_list *next;
  size_t idx;
  struct exit_function fns[32];
};
```

In `__run_exit_handlers` the `ef_cxa` branch is essentially:

```c
case ef_cxa:
  /* glibc demangles before the call */
  cxafct = f->func.cxa.fn;
  PTR_DEMANGLE (cxafct);
  cxafct (f->func.cxa.arg, status);
  break;
```

Attack with an arbitrary write (e.g. a libc-leaked, tcache-poisoned chunk):

1. Forge a fake `exit_function_list` (a single entry suffices): `idx = 1`,
   `fns[0].flavor = 4` (`ef_cxa`).
2. Set `fns[0].func.cxa.fn` to the **mangled** value of your target. Mangling is
   `ROL(target ^ pointer_guard, 0x11)`; if the pointer guard is leaked or has been
   zeroed, `fn = ROL(system, 0x11)` and `arg = address of "/bin/sh"`.
3. Overwrite `__exit_funcs` to point at the fake list, then let the program `exit()`.

!!! warning
    Without the pointer guard you cannot forge a valid mangled pointer; modern chains
    either leak `fs:0x30`, or zero the guard, or pivot to a target that is robust to the
    mangling (e.g. the older `__run_exit_handlers` reads where `system`-shaped values
    survive). A `?? example` of the full layout is in the nobodyisnobody writeup.

## Detection

- Indirect calls at exit to addresses outside the registered DSO finalizer set; a
  CFI/forward-edge checker (e.g. SafeStack/CET shadow-stack on returns) does not stop
  this forward call but allow-list CFI on `__run_exit_handlers` does.
- Heap canaries / hardened mallocs that catch the precursor write primitive.

## Mitigation

- glibc's `PTR_MANGLE`/`PTR_DEMANGLE` of the `cxa.fn` pointer is the in-place defense;
  it forces a pointer-guard leak.
- Recent glibc moved the exit handler list to read-only-after-init protection in some
  configurations (`PROTECT_*`), and full-RELRO removes adjacent overwrite targets.

## References

- [Code execution on the last libc — nobodyisnobody/docs](https://github.com/nobodyisnobody/docs/blob/main/code.execution.on.last.libc/README.md)
