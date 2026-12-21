# Byte-by-Byte Canary Brute Force (forking servers)

> Recover a stack canary one byte at a time against a forking server: children share the parent's canary, so crash-vs-survive after overwriting a single byte reveals it without leaking memory.

## Mechanism

!!! note "Why it works"
    The stack canary is chosen once at process startup and checked before every
    protected `ret`. A wrong canary aborts the process; a correct one passes
    silently. Normally you can't guess all 8 bytes (≈2^56 of useful entropy).

    But "fork() calls effectively create a copy of the parent process," so every
    child of a forking server holds the **same** canary value. On a crash only the
    child dies — the parent keeps serving with the identical canary. That makes
    each child a **single-byte oracle**:

    - Overflow exactly up to and including **one** canary byte, with one guessed
      value.
    - If the guess is wrong, the canary check fails and the child crashes.
    - If the guess is right, the check passes (so far) and the request proceeds
      normally — a distinguishable "survive" signal.

    Iterate 0x00–0xFF for that byte; the value that doesn't crash is correct, then
    move to the next byte. The invariant the canary relied on — *the secret must be
    guessed all-at-once* — collapses to a **linear** search because partial
    correctness is observable.

## Walkthrough

Cost for a 64-bit canary: the least-significant byte is a fixed `0x00` on Linux,
leaving ~7 unknown bytes → at most 256 × 7 ≈ **1,792 tries** (vs 2^56 blind).

```python
canary = b"\x00"                  # LSB is the NUL terminator byte on Linux
for pos in range(1, 8):           # recover bytes 1..7
    for guess in range(0x100):
        payload  = b"A"*OFFSET            # fill up to the canary
        payload += canary + bytes([guess]) # known bytes + this guess
        child = connect(target)
        send(child, payload)
        if survived(child):       # no crash -> this byte is correct
            canary += bytes([guess])
            break
print("canary =", canary.hex())   # ~1792 connections worst case
```

Expected behaviour: for each byte position, 255 of the 256 attempts crash the
forked child (connection reset / no normal response), and exactly one survives —
that byte is recovered. After 7 rounds the full canary is known and can be
replayed in the real overflow.

!!! warning "Conditions: fork, no NUL-append, observable survival"
    Works only when (a) the server **forks** and keeps the same canary, (b) the
    input path is binary-safe (e.g. `read`/`recv`, not a NUL-terminating string
    copy that would truncate at the `0x00` byte), and (c) crash vs. success is
    distinguishable. Per-request `execve` re-randomizes the canary and defeats it.

## Detection

Like [ASLR brute force](aslr-brute-force.md), it generates a flood of child
crashes — `__stack_chk_fail` aborts, `*** stack smashing detected ***` log lines,
and core dumps — before each byte is found, which crash-rate monitoring can flag.

## Mitigation

(*What stops it.*) Re-randomize the canary per connection (re-exec rather than
fork-only), detect/throttle abnormal crash rates per client, and pair canaries
with mitigations that don't depend on a single secret (shadow stacks). The same
fork-inheritance weakness underlies [stack reading](stack-reading.md).

## References

- bananamafia. *Brute-Forcing x86 Stack Canaries.* —
  <https://bananamafia.dev/post/binary-canary-bruteforce/>
- CTF101. *Stack Canaries.* —
  <https://ctf101.org/binary-exploitation/stack-canaries/>
