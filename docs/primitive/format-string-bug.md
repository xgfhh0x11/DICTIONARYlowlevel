# Format String Bug

> Attacker-controlled input used as the *format* argument to a `printf`-family function leaks memory via `%x`/`%p`/`%s` and writes arbitrary values via `%n`.

## Mechanism

!!! note
    The bug class is simple and structural: user input is passed where a literal
    format string belongs — `printf(user)` instead of `printf("%s", user)`. A
    variadic format function blindly fetches arguments (from registers/stack) for
    every conversion specifier, even though the caller supplied none. The security
    boundary crossed is "data vs. format": `%x`/`%p` disclose successive
    stack/register slots; `%s` dereferences a slot as a pointer to leak a string
    (defeating ASLR/stack-canary secrecy); and `%n` **writes** the number of bytes
    printed so far into the address held in the corresponding slot, yielding an
    arbitrary write. Narrow forms `%hn` (2-byte) and `%hhn` (1-byte) plus field-width
    padding control the value; positional `%N$` notation selects an exact slot.

## Walkthrough

Conceptual progression (from public references):

1. Find a sink where input reaches the format parameter (`printf`, `fprintf`,
   `snprintf`, `syslog`, …).
2. Send `%p %p %p …` or `%N$p` to map the stack and locate the offset at which your
   own buffer appears.
3. Use `%s` against a leaked pointer to disclose libc/stack/canary values.
4. Place the target address in the buffer, then write with
   `%<width>c%N$n` (or split into `%hhn` byte-writes to assemble a full value).

```text
# leak the 6th argument slot as a pointer:
%6$p
# write the byte count so far into the address at slot N:
AAAA%<pad>c%N$n
```

!!! warning
    `%n` write targets must already sit in a controllable slot, and exact offsets
    depend on calling convention and buffer placement — verify per target.

## Detection

- Compile-time: `-Wformat -Wformat-security` / `-Werror=format-security` flag
  non-literal format arguments; lint/grep for format functions with variable formats.
- Runtime: `_FORTIFY_SOURCE` rejects `%n` in writable-segment format strings; WAF/IDS
  signatures on `%n`/`%hn` in untrusted input.

## Mitigation

- Always use a constant format string: `printf("%s", input)`.
- Build with `-Wformat-security` and `_FORTIFY_SOURCE=2`.
- Validate/escape input that may contain `%`; full RELRO + ASLR limit the impact of
  any resulting write.

## References

- [Format String Vulnerability — CTF Wiki](https://ctf-wiki.mahaloz.re/pwn/linux/fmtstr/fmtstr_intro/)
- [Format string attack — OWASP](https://owasp.org/www-community/attacks/Format_string_attack)
