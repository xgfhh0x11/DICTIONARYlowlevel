# GOT/PLT overwrite

> Overwriting a Global Offset Table entry so a later library call jumps to attacker-chosen code.

## Mechanism

Dynamically-linked ELF binaries resolve external functions through the PLT (per-function
stub code) and the GOT (resolved runtime addresses). Under default *lazy binding*, a
function's address is not resolved until first call: the PLT stub jumps through the GOT
entry, which initially points back into the PLT to invoke `_dl_runtime_resolve`, which
writes the real libc address into the GOT slot.

!!! note
    Because lazy binding must write the GOT at runtime, `.got.plt` is **writable**. A PLT
    call dereferences the GOT entry as a function pointer — so an attacker with a write
    primitive who overwrites e.g. `free@got` with the address of `system` causes the next
    `free(x)` to execute `system(x)`, yielding code execution.

## Walkthrough

The classic case uses a format-string write (`format-string-write`) in a loop. Find the
buffer's stack offset with `%p` (here offset 5), then use pwntools to write the GOT slot:

```python
# elf.got['printf'] -> address of the GOT slot holding printf's resolved pointer
# libc.sym['system'] -> value to write into that slot
payload = fmtstr_payload(5, {elf.got['printf'] : libc.sym['system']})
```

After this write, every subsequent `printf(buffer)` instead executes `system(buffer)`, so
sending `/bin/sh` yields a shell. Useful tooling: `elf.got['func']` / `elf.plt['func']`,
and on the CLI `readelf -r ./vuln` (GOT relocations) and `objdump -j .plt -d ./vuln`. With
PIE off (or a leaked base) the slot address is a constant offset from the image base.

!!! warning
    The same idea applies to any write-what-where: overwrite the target's GOT entry, then
    trigger the corresponding library call.

## Detection

A GOT slot pointing somewhere other than a valid PLT-resolver or libc target (e.g. into
`system`, or a stack/heap/ROP region) is the indicator. Watch for writes to `.got.plt`
from non-loader code and PLT calls landing at unexpected callees.

## Mitigation

**Partial RELRO** (common default) marks only the non-PLT GOT read-only; `.got.plt` stays
writable for lazy binding, so the overwrite still works. **Full RELRO**
(`-Wl,-z,relro,-z,now`) forces eager binding at startup and marks the entire GOT read-only,
so a write then faults — attackers must pivot to hooks, exit handlers, vtables, or
`ret2dlresolve`.

## References

- [PLT and GOT — ir0nstone notes](https://ir0nstone.gitbook.io/notes/binexp/stack/aslr/plt_and_got)
- [Exploiting a GOT overwrite — ir0nstone notes](https://ir0nstone.gitbook.io/notes/binexp/stack/got-overwrite/exploiting-a-got-overwrite)
