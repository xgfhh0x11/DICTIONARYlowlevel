# Buffer underwrite

> Write *before* the start of a buffer, via a negative index or pointer decremented below its base (CWE-124).

## Mechanism

!!! note
    CWE-124 (Buffer Underwrite / "Buffer Underflow"): *"The product writes to a
    buffer using an index or pointer that references a memory location prior to
    the beginning of the buffer."* It occurs *"when a pointer or its index is
    decremented to a position before the buffer, when pointer arithmetic
    results in a position before the beginning of the valid memory location, or
    when a negative index is used."*

The invariant — same root as the under-read but on the *write* path, which is
far more dangerous. The store lands in memory the program did not intend to
modify. MITRE: it *"will very likely result in the corruption of relevant
memory, and perhaps instructions, possibly leading to a crash. If the corrupted
memory can be effectively controlled, it may be possible to execute arbitrary
code."* A classic trigger is a backward-scanning loop whose terminating
condition can be skipped, walking the index below 0.

## Walkthrough

Based on MITRE's `trimTrailingWhitespace` example — an all-whitespace input
drives the loop below the buffer:

```c
int len = index - 1;              // last char index
while (isspace(message[len])) {   // BUG: no len >= 0 guard
    message[len] = '\0';          // underwrite when len goes negative
    len--;
}
```

Expected behavior: if the input is entirely whitespace, the loop never finds a
non-space char, so `len` decrements past 0 and `message[len] = '\0'` writes NUL
bytes into memory *before* the buffer — corrupting adjacent data/metadata.
With a controllable target this becomes an
[arbitrary write](arbitrary-write-primitive.md); otherwise it crashes. On the
heap, underwriting into a preceding chunk's metadata feeds allocator attacks
([off-by-null poison](off-by-null-poison-null-byte.md),
[unsafe unlink](unsafe-unlink.md)).

## Detection

- AddressSanitizer redzones flag the underflow write.
- Static analysis flags decrementing loop indices without a lower-bound guard.

## Mitigation

- Guard backward loops with `len >= 0`.
- Validate `0 <= index < len` before any indexed store.
- Stack canaries / heap metadata hardening catch some downstream corruption,
  but the fix is the bounds check.

## References

- [CWE-124: Buffer Underwrite ('Buffer Underflow') (MITRE)](https://cwe.mitre.org/data/definitions/124.html)
