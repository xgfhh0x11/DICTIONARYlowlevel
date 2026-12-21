# Pointer Guard / PTR_MANGLE bypass

> Recovering or neutralizing glibc's pointer-mangling secret so that mangled stored function pointers (atexit handlers, jmp_buf) can be forged to attacker-chosen targets.

## Mechanism

glibc protects certain stored function pointers (exit handlers, `jmp_buf` saved by
`setjmp`, TLS destructors) by *mangling* them: the pointer is XORed with a per-process
64-bit secret held in the Thread Control Block at `fs:0x30` (the `pointer_guard` field),
then rotated. `PTR_DEMANGLE` reverses the rotate and XOR just before the pointer is
used. The intent is that an attacker who overwrites a stored pointer cannot predict the
resulting demangled value.

!!! note
    Mangling is **not encryption** — it is a single XOR plus a fixed rotate, so it
    falls to a known-plaintext attack. On x86-64 the macros are roughly:

    ```
    PTR_MANGLE:   xor %fs:0x30, reg ;  rol $0x11, reg
    PTR_DEMANGLE: ror $0x11, reg    ;  xor %fs:0x30, reg
    ```

    The crossed boundary is *control-flow integrity of stored pointers*. If an attacker
    learns the secret, mangling adds zero protection. Two public weaknesses make this
    practical: (1) for any one slot whose plaintext target is known (e.g. `_dl_fini`
    registered in `__exit_funcs`), the secret is `ror(mangled, 0x11) ^ plaintext`;
    (2) in glibc 2.4–2.17 the guard was left at zero for statically-linked binaries
    (CVE-2013-4788), and `LD_POINTER_GUARD` was historically honored even for
    set-uid programs.

## Walkthrough

High-level path, mirroring the public exit-handler write-ups:

1. Leak a mangled pointer whose plaintext you can guess — classically the
   `_dl_fini`-derived entry in glibc's `__exit_funcs` list ([address-leak.md](address-leak.md),
   [arbitrary-read-primitive.md](arbitrary-read-primitive.md)).
2. Recover the secret by inverting the operation:

   ```c
   guard = ror(leaked_mangled, 0x11) ^ known_plaintext;   // single XOR/rotate
   ```
3. Forge any target by re-mangling with the recovered guard, then overwrite a
   stored-pointer slot with it:

   ```c
   forged = rol(target ^ guard, 0x11);   // passes PTR_DEMANGLE -> target
   ```
4. Let the demangle site run (process exit, `longjmp`, TLS teardown) to redirect flow —
   see [exit-handler-hijack-via-ptr-mangle-bypass.md](exit-handler-hijack-via-ptr-mangle-bypass.md).

??? example "Static-binary degenerate case (CVE-2013-4788)"
    With a zero guard, `mangled = rol(target, 0x11)` and no leak is needed; overwriting
    a `jmp_buf` redirects `longjmp` directly. Affected glibc 2.4–2.17 static builds.

!!! warning
    The bypass needs either an info leak (dynamic binaries) or the zero-guard / env
    weakness (legacy static binaries). It is a force-multiplier, not a standalone bug.

## Detection

- An arbitrary read targeting `fs:0x30` / TCB `pointer_guard`, or reads walking the
  `__exit_funcs` / `initial` exit-handler list.
- Exit-time or `longjmp`-time control flow to addresses outside the legitimate code
  map; crashes in `__run_exit_handlers`.
- For static binaries: shipping artifacts built against glibc ≤ 2.17.

## Mitigation

- Patch glibc (CVE-2013-4788 fixed in 2.17+; guard randomized for static builds).
- Avoid leaking libc/loader pointers; ASLR + relro + stack canaries reduce leak avenues.
- Treat any process honoring `LD_POINTER_GUARD` on privileged binaries as misconfigured.
- Newer glibc additionally hardens the exit-handler path; keep it current.

## References

- [Notes on abusing exit handlers, bypassing pointer mangling and glibc ptmalloc hooks (m101)](https://m101.github.io/binholic/2017/05/20/notes-on-abusing-exit-handlers.html)
- [CVE-2013-4788 - eglibc PTR_MANGLE vulnerability (Hector Marco)](https://hmarco.org/bugs/CVE-2013-4788.html)
