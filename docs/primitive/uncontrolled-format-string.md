# Uncontrolled format string

> When attacker-controlled data is passed as the *format* argument of `printf`-family functions, conversion specifiers like `%p` and `%n` read and write the function's variadic argument slots — leaking memory and writing to arbitrary addresses.

## Mechanism

CWE-134 (Use of Externally-Controlled Format String) occurs when "the product uses a
function that accepts a format string as an argument, but the format string
originates from an external source." `printf(user)` is the canonical bug: `printf`
expects the first argument to be a trusted template and any `%` directives to be
backed by *caller-supplied* variadic arguments. When the user controls the template,
each `%` specifier consumes the next slot in the variadic ABI — registers then stack —
regardless of whether the caller passed anything there.

!!! note
    The invariant violated is "the number and type of conversion specifiers match the
    variadic arguments actually passed." Break it and:

    - `%p` / `%x` *read* successive argument slots and print them — leaking stack
      contents, saved pointers, canaries, and libc/PIE addresses (a
      `format-string-read`).
    - **Direct parameter access** `%N$` selects the N-th argument without walking the
      ones before it: `%7$p` prints the 7th slot directly. This lets an attacker
      index straight to a value of interest, and (combined with a target address
      placed on the stack) to the slot used by a write.
    - `%n` does not print; it *writes* the count of characters output so far into the
      `int *` taken from the corresponding argument slot. By padding the output with
      field-width (`%100c`) and placing a target address in an argument slot, the
      attacker controls both the value and the destination — a write primitive. The
      length modifiers `%hn` (2 bytes) and `%hhn` (1 byte) allow narrow, staged
      writes so a full pointer can be built without printing billions of characters.

## Walkthrough

The vulnerable program (CWE-134 demonstrative shape):

```c
#include <stdio.h>
int main(int argc, char **argv) {
    char buf[256];
    fgets(buf, sizeof buf, stdin);
    printf(buf);            // VULNERABLE: user data is the format string
    return 0;
}
```

Leak the stack with pointer conversions and direct parameter access:

```
$ printf '%p %p %p %p\n' | ./fmt
0x7ffd... 0x7f... 0x55... (nil)
$ printf 'AAAA.%6$p\n' | ./fmt          # direct access to the 6th argument slot
AAAA.0x41414141                          # our "AAAA" appears -> offset 6 is our buffer
```

Once the controlled offset is known, write with `%n`. Place the target address in the
buffer, pad the printed length to the desired value, then aim `%n` at it:

```
# pseudo-layout: [target addr][padding...]%<width>c%<offset>$hn
# %<offset>$hn writes (chars printed so far) into *target as a 2-byte value
```

!!! warning
    `%n` writes are easy to get wrong: the character count is *cumulative*, so build
    larger 16-bit halves first and order writes by value. Modern glibc with
    `_FORTIFY_SOURCE` rejects `%n` in writable-format strings, and many distros build
    with `-Wformat-security` / `-Werror=format-security`, so a literal `printf(user)`
    often will not compile or will abort at runtime.

??? example "Why offset matters"
    The "offset" (e.g. `6$`) is the distance in argument slots from `printf`'s first
    variadic slot to where your input bytes sit on the stack. Find it by sending a
    marker like `AAAA` followed by `%1$p %2$p ...` and noting which index prints
    `0x41414141`. From there, `%offset$p` reads your own controlled words and
    `%offset$n` writes through a pointer you planted.

## Detection

- Compile with `-Wformat -Wformat-security`; GCC/Clang flag non-literal format
  strings. `-Werror=format-security` turns them into build failures.
- Static analysis and code review for any `printf`/`fprintf`/`sprintf`/`syslog`/`err`
  call whose format argument is not a string literal.
- Runtime: `_FORTIFY_SOURCE` aborts on `%n` in a writable format string.

## Mitigation

- Keep the format string static and never user-controlled: `printf("%s", user)`
  instead of `printf(user)` (CWE-134's primary mitigation).
- Prefer APIs without `%n` where possible; on glibc, mappings of the format string in
  read-only memory disable `%n`.
- Validate/encode externally sourced data before it reaches a formatting function.

## References

- [CWE-134: Use of Externally-Controlled Format String](https://cwe.mitre.org/data/definitions/134.html)
- [CTF-Wiki: Format String Vulnerability (fmtstr intro)](https://ctf-wiki.org/pwn/linux/user-mode/fmtstr/fmtstr-intro/)
