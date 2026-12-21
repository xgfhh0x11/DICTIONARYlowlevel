# Format string write (%n write-what-where)

> Use %n / %hn with an attacker-controlled format string to write arbitrary values anywhere.

## Mechanism

`%n` does not print — it **writes the number of characters output so far** into the
integer pointer taken from the corresponding argument slot. By controlling that
pointer (placed on the stack via the attacker buffer) and inflating the printed
character count with width specifiers (`%100c`), an attacker writes an arbitrary value
to an arbitrary address: a write-what-where primitive.

!!! note
    Length modifiers narrow the write: `%hn` writes 2 bytes, `%hhn` writes 1 byte —
    so a full 8-byte pointer is composed from a few staged short writes, avoiding
    absurd character counts. Direct-parameter access (`%7$n`) selects exactly which
    stack slot holds the target pointer.

## Walkthrough

```c
snprintf(buf, 128, argv[1]);   // CWE-134: user-controlled format string
```

A direct-parameter write at the 4th argument slot:

```
%4$n
```

In practice pwntools automates the staged `%hn`/`%hhn` chain:

```python
payload = fmtstr_payload(offset, {location: value})
# offset = stack index where the buffer starts
# writes `value` to `location` via short writes
```

**Expected behaviour:** the address `location` (e.g. a GOT entry, a saved return
address, `.fini_array`, or `__malloc_hook`) is overwritten with `value`, enabling a
control-flow hijack.

## Detection

`-Wformat-security` flags non-literal formats; FORTIFY (`-D_FORTIFY_SOURCE=2`)
rejects `%n` in writable-format strings at runtime. Crash/abort signatures appear
when staged writes corrupt unintended memory.

## Mitigation

Pass literal formats only. FORTIFY blocks `%n` in many cases; Full RELRO makes the
GOT read-only (removing a common target); ASLR/PIE forces an accompanying leak.

## References

- [CWE-134: Use of Externally-Controlled Format String](https://cwe.mitre.org/data/definitions/134.html)
- [CTF-Wiki: Format string introduction](https://ctf-wiki.org/pwn/linux/user-mode/fmtstr/fmtstr-intro/)
