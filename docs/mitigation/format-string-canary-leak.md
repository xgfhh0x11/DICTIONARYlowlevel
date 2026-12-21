# Format-String Canary Leak

> A `printf(user_input)` format-string bug lets `%p`/`%N$p` read the stack canary, which is then replayed inside an overflow so `__stack_chk_fail` never fires.

## Mechanism

!!! note
    `printf` pulls arguments per the format string; when the string is
    attacker-controlled but no matching args were passed, each `%p`/`%x` consumes
    the *next* slot up the stack (registers first on x86-64, then the stack).
    Positional `%N$p` reads the Nth variadic slot directly, pinpointing the
    canary's fixed offset. The canary is identifiable because its
    least-significant byte is `0x00` (a null terminator to stop string overruns),
    so the leaked value "ends in 00" and is distinguishable from libc/stack
    addresses (often `0x7f…`).

Once leaked, the overflow writes the *original* canary back into the canary slot;
the epilogue compares it against the reference TLS canary, they match, and the
`__stack_chk_fail` abort is skipped — defeating the stack-smashing protector.

## Walkthrough

Find the canary offset by spraying `%p`; in a worked example it sat at `%23$p`
and leaked as `0xcc987300` (note the trailing `00`). Reuse it in the overflow:

```python
canary = int(io.recvline().strip(), 16)   # leaked via %23$p, ends in 00
payload  = b'A' * 64        # fill buffer up to the canary
payload += p32(canary)      # restore the exact canary -> passes the check
payload += b'A' * 12        # saved registers / EBP padding
payload += p32(target_function)  # overwrite saved return address
```

Expected: the program prints `0xcc987300`; on the second pass the canary check is
satisfied and execution returns to `target_function`.

## Detection

The leak itself is silent; the absence of a `*** stack smashing detected ***`
abort after the overflow indicates a successful canary replay.

## Mitigation

This *defeats* [stack canaries](stack-canaries-stack-protector.md) — they only
work while secret. It requires a format-string read primitive *and* an overflow,
and the canary is per-process, so it must be re-leaked after any `fork`+`exec`
that re-randomizes it (a forking server that does *not* re-exec keeps the same
canary, which makes this practical). Defenses: never pass user input as a format
string (`-Werror=format-security`), and [FORTIFY_SOURCE](fortify-source.md)=2
restricts dangerous `%n`. Compare
[byte-by-byte canary brute force](byte-by-byte-canary-brute-force.md) and
[stack canary leak](stack-canary-leak.md).

## References

- [Stack Canaries — ir0nstone Cybersecurity Notes](https://ir0nstone.gitbook.io/notes/binexp/stack/canaries)
