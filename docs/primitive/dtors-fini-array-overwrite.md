# .dtors / .fini_array overwrite

> Overwrite an ELF destructor function-pointer array so the C runtime calls attacker-controlled code at program termination.

## Mechanism

!!! note
    When a process terminates normally, the C runtime executes its
    *termination* sections. On old gcc this was `.dtors`; on modern ELF it is
    `.fini_array` (plus `.fini`). `__libc_csu_fini` iterates the function
    pointers between `__fini_array_start` and `__fini_array_end`, calling each
    in **reverse order** with no argument. The array is just a list of code
    pointers in a writable data section — so any **write-what-where** that
    reaches an entry converts "program exits" into "program jumps to my
    pointer."

The invariant: control flow at exit is driven by a *data* table, not by
return-address integrity. Two classic uses:

- **Direct hijack** — overwrite an entry with shellcode / a `one_gadget`.
- **Re-entry / loop trick** — overwrite an entry with the address of `main`
  (or the saved return slot of `__libc_csu_fini`) so the program effectively
  *restarts* at exit, giving a second pass against a one-shot bug (e.g. a
  format string), which is how ASLR/NX get defeated iteratively.

!!! warning
    Under **Full RELRO** the `.fini_array` section is mapped **read-only**
    (just like the GOT), killing this vector. It only works with Partial/No
    RELRO. Old `.dtors` used `0xffffffff`/`0x00000000` sentinel markers; the
    classic attack overwrote the null sentinel with a shellcode address.

## Walkthrough

Find the array and check writability:

```bash
$ readelf -SW ./vuln | grep -E 'fini_array|dtors'
  [19] .fini_array  FINI_ARRAY  080496dc 0006dc 000008 00  WA  0   0  4
$ checksec ./vuln
    RELRO:    Partial RELRO        # .fini_array is writable
```

Format-string re-entry payload (CODEGATE-style): aim a `%hn` write at the
`.fini_array` entry, replacing its low 16 bits with the low half of `main`:

```python
from pwn import *
fini = 0x080496dc                  # .fini_array[0]
# write low 2 bytes of main() into fini via positional %hn
payload  = b"%" + str(main_lo).encode() + b"c%11$hn"
payload  = payload.ljust(0x20, b'A') + p32(fini)
p.sendline(payload)
```

Expected behavior: on exit, instead of the legitimate destructor, `main()` is
invoked again — the binary "restarts," letting you leak libc on pass 1 and
overwrite `printf@GOT` with `system` on pass 2.

??? example "Why reverse order matters"
    `__libc_csu_fini` decrements its index from `__fini_array_end` toward
    `__fini_array_start`; the *last* registered destructor runs first. With
    two entries you can overwrite the loop's saved return address on the stack
    to point back at `__libc_csu_fini`, causing it to re-iterate — a clean
    infinite-exploitation loop.

## Mitigation

- **Full RELRO** (`-Wl,-z,relro,-z,now`) makes `.fini_array` read-only.
- PIE + ASLR raises the cost of computing the target address.
- The technique is dead on hardened modern toolchains where Full RELRO is the
  default; pivot to [exit-handler abuse](run-exit-handlers-abuse.md) or
  [FILE-stream techniques](io-2-1-stdout-leak.md) instead.

## References

- [WWW2Exec — .dtors and .fini_array (HackTricks)](https://github.com/HackTricks-wiki/hacktricks/blob/master/src/binary-exploitation/arbitrary-write-2-exec/www2exec-.dtors-and-.fini_array.md)
- [CTF_WRITEUPS — CODEGATE 2016 pwnable/oldschool (smokeleeteveryday)](https://github.com/smokeleeteveryday/CTF_WRITEUPS/tree/master/2016/CODEGATE/pwnable/oldschool)
