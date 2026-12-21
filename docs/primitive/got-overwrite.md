# GOT Overwrite

> Overwrite a writable Global Offset Table entry (no/partial RELRO) so the next library call is redirected to `system`/one_gadget.

## Mechanism

!!! note
    The Global Offset Table (`.got.plt`) holds the resolved addresses of external
    library functions, populated lazily by the dynamic linker on first call. The
    security boundary is whether that table is writable. Under **no RELRO** or
    **partial RELRO**, the GOT remains writable, so an arbitrary write can replace
    an entry (e.g. the slot for `printf`, `free`, `strlen`) with an attacker address.
    The next call to that imported function then transfers control to the chosen
    target — turning any write-what-where into control-flow hijack. **Full RELRO**
    resolves all symbols eagerly at load and remaps the GOT read-only, removing the
    target entirely.

## Walkthrough

Conceptual recipe:

1. Confirm RELRO state (`checksec`): the technique needs no/partial RELRO; locate
   the target GOT entry (`objdump -R`).
2. Obtain an arbitrary write — stack overflow into a writable global, format-string
   `%n` ([format-string-bug.md](format-string-bug.md)), or a heap primitive.
3. Overwrite the chosen GOT entry with `system`/one_gadget (using a leak to defeat
   ASLR).
4. Ensure the hijacked call's argument is controlled (e.g. a buffer holding
   `"/bin/sh"`), then trigger the call.

```text
*got['free'] = &system     # then free(ptr-to-"/bin/sh") executes a shell
```

!!! warning
    Partial RELRO still leaves `.got.plt` writable; only full RELRO removes the
    target. one_gadget constraints may require register/stack state to be right at
    the call site.

## Detection

- Periodically hash/verify GOT contents against expected resolved addresses.
- Page-protection or hardware watchpoints alerting on writes into `.got`/`.got.plt`.
- Imported-call targets resolving outside the corresponding library's `.text`.

## Mitigation

- Build with **Full RELRO**: `-Wl,-z,relro,-z,now` → GOT read-only after load.
- ASLR/PIE plus info-leak prevention; CFI on indirect calls.
- Partial RELRO at minimum keeps the GOT above program globals (weak — it stays
  writable).

## References

- [Relocation Read-Only (RELRO) — CTF101](https://ctf101.org/binary-exploitation/relocation-read-only/)
- [RELRO — ir0nstone Notes](https://ir0nstone.gitbook.io/notes/binexp/stack/relro)
