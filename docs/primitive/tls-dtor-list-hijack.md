# tls_dtor_list hijack

> Overwriting glibc's thread-local `tls_dtor_list` so that on thread/process exit `__call_tls_dtors` demangles and calls an attacker-controlled function pointer with an attacker-controlled argument.

## Mechanism

!!! note
    C++11 `thread_local` objects with destructors register cleanup via
    `__cxa_thread_atexit_impl` (glibc `stdlib`/`nptl`, e.g. `cxa_thread_atexit_impl.c`).
    Each registration allocates a node and **prepends** it to the per-thread linked list
    `tls_dtor_list`. The node is:

    ```c
    struct dtor_list {
        dtor_func func;          /* destructor, stored POINTER-MANGLED */
        void *obj;               /* argument passed to func            */
        struct link_map *map;    /* owning DSO                          */
        struct dtor_list *next;
    };
    ```

    On exit, `exit()` → `__run_exit_handlers()` calls `__call_tls_dtors()` while
    `tls_dtor_list != NULL`. It walks the list and, for each node, **demangles** `func` and
    invokes `func(obj)`. So if an attacker can write a `dtor_list` node (or point
    `tls_dtor_list` at a fake one), exit triggers `call(controlled_func, controlled_obj)`.

    The catch is **pointer guard** (PTR_MANGLE): `func` is not stored raw. At registration:

    ```c
    encoded = ROL(func ^ pointer_guard, 0x11)     /* PTR_MANGLE: XOR then rotate-left 17 */
    ```

    and at call time `__call_tls_dtors` reverses it:

    ```c
    func = ROR(encoded, 0x11) ^ pointer_guard     /* PTR_DEMANGLE: rotate-right 17 then XOR */
    ```

    `pointer_guard` lives in the TCB at `fs:0x30`. To plant a working `func` the attacker
    must supply `ROL(target ^ guard, 0x11)`, i.e. they must defeat the guard.

## Walkthrough

Two ingredients: write a fake `dtor_list` node and a correctly-mangled `func`.

**1. Recover / neutralise the pointer guard.** The guard is per-thread and (for the same
run) constant. Common defeats:

- **Leak a known mangled pointer.** If a pointer to a *known* function (e.g. `_dl_fini`,
  often registered in the exit-handler machinery) can be leaked in its mangled form, recover
  the guard algebraically:

  ```c
  /* mangled = ROL(known_func ^ guard, 0x11)  =>  guard = ROR(mangled, 0x11) ^ known_func */
  guard = ROR(leaked_mangled, 0x11) ^ known_func_addr;
  ```

- **Zero the guard.** If an arbitrary write can set `fs:0x30` (or the TCB copy) to `0`,
  mangling collapses to `func = ROR(encoded, 0x11)`, so a plain `ROL(target, 0x11)` is the
  required stored value — no secret needed.

**2. Forge the node and pivot exit into it.**

```c
struct dtor_list fake;
fake.func = (dtor_func) ROL( (uintptr_t)system ^ guard, 0x11 );  /* mangled */
fake.obj  = (void *) addr_of_binsh;   /* argument == first arg => system("/bin/sh") */
fake.map  = 0;
fake.next = 0;

/* arbitrary write: make tls_dtor_list point at &fake */
*tls_dtor_list_ptr = &fake;

exit(0);   /* __run_exit_handlers -> __call_tls_dtors -> system("/bin/sh") */
```

??? example "Call sequence at exit"
    `exit` → `__run_exit_handlers` → (if `tls_dtor_list`) `__call_tls_dtors` → for each node:
    `cur->func` is `PTR_DEMANGLE`'d → `cur->func(cur->obj)`. The list is consumed
    (`tls_dtor_list = cur->next`) as it walks, so a single forged node with `next = NULL`
    fires exactly once and stops cleanly.

!!! warning
    PTR_MANGLE uses **rotate**, not shift: `ROL`/`ROR` by `0x11` (17) bits on a 64-bit value
    — using a logical shift produces a wrong mangle and the call jumps to garbage. Also the
    guard at `fs:0x30` is independent of the stack canary and of the `__pointer_chk_guard`
    used elsewhere; leak/recover the *right* one. Statically-linked binaries historically had
    a weak/zero guard (CVE-2013-4788), making this trivially exploitable there.

## Detection

- A `tls_dtor_list` head pointing into the heap/BSS at a location the program never
  registered, or a node whose `func` demangles to a non-text address, indicates tampering.
- RELRO + CFI builds and abort-on-demangle-failure reduce the surface.

## Mitigation

- Keep pointer guard randomised (avoid the static-binary zero-guard bug; CVE-2013-4788).
- Harden the arbitrary-write primitive that lets `tls_dtor_list` / a node be forged — this
  technique is only a *finalizer*, not a memory-corruption bug itself.

## References

- [Notes on abusing exit handlers, bypassing pointer mangling and glibc ptmalloc hooks — m101 / binholic](https://m101.github.io/binholic/2017/05/20/notes-on-abusing-exit-handlers.html)
- [Bypassing Pointer Guard in Linux's glibc — InfoSect](https://blog.infosectcbr.com.au/2020/04/bypassing-pointer-guard-in-linuxs-glibc.html)
- [CVE-2013-4788 — Eglibc PTR_MANGLE weakness (hmarco.org)](https://hmarco.org/bugs/CVE-2013-4788.html)
