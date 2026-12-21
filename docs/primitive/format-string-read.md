# Format string read

> Use %x/%p/%s in an attacker-controlled format string to leak stack and memory.

## Mechanism

When attacker-controlled data is passed as the *format string itself* — e.g.
`printf(user_input)` instead of `printf("%s", user_input)` — the variadic function
interprets embedded conversion specifiers and pulls arguments that were never
supplied. Because it trusts the format string for the count/type of arguments,
`%x`/`%p` read successive words off the stack and `%s` treats a stack word as a
pointer and dereferences it (until a NUL).

!!! note
    Positional / direct-parameter syntax `%N$x` jumps to the Nth argument slot
    directly without padding, letting you target a precise stack offset once you've
    located your buffer.

## Walkthrough

```c
printf(argv[1]);   // VULNERABLE: user controls the format string
```

Leaking stack words:

```
$ ./example "Hello World %p %p %p %p %p %p"
Hello World 000E133E 000E133E 0057F000 CCCCCCCC CCCCCCCC CCCCCCCC
```

Targeted read with direct-parameter access — `%8$p` leaks the 8th stack value:

```
%8$p||||
```

Placing a chosen address in the buffer and reading it back with `%N$s` (where `N` is
the offset at which your buffer appears on the stack) yields an **arbitrary memory
read**. Common uses: leak a libc/PIE pointer to defeat ASLR, or read a stack canary.

## Detection

`-Wformat -Wformat-security` warns at compile time on non-literal formats; FORTIFY
(`-D_FORTIFY_SOURCE=2`) restricts `%n` but not reads. Fuzzing with `%n%n%n` style
inputs reveals format-string sinks.

## Mitigation

Always pass a literal format (`printf("%s", user)`). Compiler warnings and static
analysis catch the bug class. ASLR raises the value of the leak but does not stop it.

## References

- [ir0nstone: Format String](https://ir0nstone.gitbook.io/notes/binexp/stack/format-string)
- [OWASP: Format string attack](https://owasp.org/www-community/attacks/Format_string_attack)
