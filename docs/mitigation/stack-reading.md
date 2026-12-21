# Stack Reading (BROP byte-by-byte canary/return leak)

> Use a crash oracle against a forking server to overwrite the canary, saved RBP, and return address one byte at a time — reducing a 2^64 search to at most 256 tries per byte and defeating canaries + 64-bit ASLR/PIE.

## Mechanism

!!! note
    Stack reading is the *Generalized stack reading* primitive from "Hacking Blind"
    (Bittau, Belay, Mashtizadeh, Mazières, Boneh — IEEE S&P 2014, DOI
    10.1109/SP.2014.22), the basis of Blind ROP (BROP).

    The threat model is a **forking server that restarts after a crash without
    re-randomizing** — i.e. `fork()`-only, no `execve()`. A forked child inherits the
    parent's address space, so the stack canary and all addresses are **constant
    across forks and crashes**. The attacker needs no copy of the binary or source,
    only a remote stack overflow and the ability to observe whether the connection
    survives.

    The core trick is a **crash oracle**. Overflow the buffer up to a sensitive value
    (canary, saved frame pointer, or saved return address) and overwrite exactly one
    byte with a guess `X`:

    - If `X` matches the real byte, the value is unchanged → the server does **not**
      crash and the request completes (socket stays open / response arrives).
    - If `X` is wrong, the corrupted value trips `__stack_chk_fail` or a later fault →
      the process crashes (the socket closes with no response).

    Repeating over `X ∈ 0..255` finds the byte in **128 attempts on average, 256
    worst case**. Advancing byte by byte recovers the full 8-byte (64-bit) canary in
    ~1024 average / 2048 worst-case requests — versus 2^64 for a blind guess.

    Generalization: after the canary come the saved frame pointer and saved return
    address, so "three words need to be read." Leaking the saved return address yields
    a valid `.text` address, **defeating ASLR/PIE on 64-bit** — previously thought
    infeasible because the full 28-bit-entropy word cannot be brute-forced at once.

    The paper's measured cost (Table I, average requests):

    | Target | Blind brute force | Stack Reading |
    | --- | --- | --- |
    | 32-bit Linux (16-bit entropy) | 2^15 | 512 |
    | 64-bit Linux (28-bit entropy) | 2^27 | 640 |
    | 64-bit Mac OS X (16-bit entropy) | 2^15 | 640 |

    A pointer-reading optimization skips bytes known to be zero/`0x7f`/`0x00` on
    x86-64, saving ~3 bytes (~384 requests) per address. In the real nginx attack,
    stack reading was 846 requests (~35% of the run); the full blind path to a shell
    was under 4,000 requests / ~20 minutes.

## Walkthrough

Stack layout the overflow walks through:
`buffer → canary → saved frame pointer (RBP) → saved return address (RIP)`.

Brute each byte, locking in the value that does *not* crash:

```python
def leak_word(offset, known):           # known = bytes already recovered
    word = b""
    for _ in range(8):                  # 8 bytes per 64-bit word
        for guess in range(256):
            payload = b"A" * offset + known + word + bytes([guess])
            if not crashes(payload):    # oracle: connection stayed open / request done
                word += bytes([guess])
                break                   # byte locked, advance
    return word

def crashes(payload):
    # send payload; return True if the socket closed with no response (wrong byte),
    # False if the request completed / connection survived (correct byte)
    ...

canary    = leak_word(offset, b"")                       # ~1024 avg / 2048 max reqs
saved_rbp = leak_word(offset, canary)
saved_rip = leak_word(offset, canary + saved_rbp)        # valid .text addr -> beats ASLR/PIE
```

Practical notes from the paper:

- A real Linux canary "always starts with zero" (its low byte is `0x00`), a useful
  sanity check on a recovered value.
- For the return address, stack reading "will not necessarily return the exact
  saved instruction pointer" — *any* non-crashing value in the `.text` range is
  acceptable. Placing zeros in the saved-frame-pointer word makes reads robust
  across worker processes.
- Non-PIE main-binary return addresses have upper byte `0x40`; library/stack
  addresses have `0x7f`.

After recovering `saved_rip`, the attacker knows where `.text` is mapped and
proceeds to the BROP gadget scan — overwriting the saved return address with
candidate code addresses and again using crash-vs-hang as the oracle.

## Detection

- A single client producing a long run of single-byte-incrementing crashes against a
  forking service is the signature: hundreds of segfaults differing by one trailing
  byte.
- Per-process crash logs from the same socket/peer, especially with
  `*** stack smashing detected ***`, indicate canary brute forcing in progress.

## Mitigation

- **Re-randomize after every crash.** The paper's primary defense: fork **and
  `execve`** on crash/spawn, which re-rolls both the canary and ASLR. "BROP cannot
  target PIE servers that rerandomize (e.g., execve) after a crash." (MySQL re-execs
  via `mysqld_safe`, so its canary changes and stack reading fails.)
- Apply **PIE** to all segments so leaked addresses do not reveal a fixed base.
- **Crash throttling**: NetBSD segvguard / grsecurity impose a delay (e.g. 30 s)
  after a segfault, making thousands of probes impractically slow.
- This primitive is the engine behind [byte-by-byte-canary-brute-force](byte-by-byte-canary-brute-force.md),
  [aslr-brute-force](aslr-brute-force.md), and [block-oriented-programming](block-oriented-programming.md);
  a disclosed canary can also be replayed as in [stack-canary-leak](stack-canary-leak.md).

## References

- [Hacking Blind (BROP paper PDF) — Bittau et al., IEEE S&P 2014](https://www.scs.stanford.edu/brop/bittau-brop.pdf)
- [Blind Return Oriented Programming (BROP) — project page](https://www.scs.stanford.edu/brop/)
- [CTF Recipes — Blind Return Oriented Programming (BROP)](https://www.ctfrecipes.com/pwn/stack-exploitation/arbitrary-code-execution/code-reuse-attack/blind-return-oriented-programming-brop)
- [HackTricks — BROP](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/binary-exploitation/rop-return-oriented-programing/brop-blind-return-oriented-programming.md)
