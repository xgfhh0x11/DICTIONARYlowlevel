# Blind Return-Oriented Programming (BROP)

> Remotely exploit a stack overflow in a service that restarts after crashing, using crash-vs-hang as an oracle to leak secrets and find ROP gadgets — without the binary.

## Mechanism

!!! note
    From Bittau, Belay, Mashtizadeh, Mazières & Boneh, *"Hacking Blind"* (IEEE
    S&P 2014). Two conditions enable blind exploitation: (a) a stack-overflow
    bug, and (b) a server that **forks/restarts workers after a crash, leaving
    ASLR and the stack canary unchanged across restarts** (the child inherits
    the parent's layout). That gives a **crash oracle**: whether a given byte
    causes a crash leaks one bit, and since layout is stable, secrets are
    brute-forced one byte at a time — linear, not 2^64.

The invariant: a restart-stable address space converts "guess a 64-bit secret"
into "guess 8 bytes, ~256 tries each." The full attack then discovers gadgets
purely from crash behavior, with no copy of the target binary.

## Walkthrough

**1. Stack reading** — leak the canary, then the saved return address, byte by
byte:

```python
known = b""
for pos in range(8):
    for guess in range(256):
        payload = b"A"*OVERFLOW + known + bytes([guess])
        if send(payload) == NO_CRASH:    # correct byte -> overflow check passes
            known += bytes([guess]); break
# 'known' is now the canary; continue past it to leak saved RBP / return addr
```

**2. Stop gadget** — find an address that returns cleanly / blocks instead of
crashing, used as a marker to tell "useful gadget" from "crash" during
scanning.

**3. BROP gadget** — a fortuitous sequence in `__libc_csu_init` that behaves
like `pop rsi; pop r15; ret` at one offset and `pop rdi; ret` at a +offset,
giving control of the first two argument registers.

**4. Find PLT entries** — scan the PLT; identify `write` (and `strcmp`) by
calling candidates with controlled args and observing the oracle.

**5. Dump the binary** — chain the BROP gadget + `write@PLT` to write the
program's own memory to the attacker socket, reconstructing the binary; then
build a normal `execve`/`dup2` ROP shell from recovered symbols.

Expected result (paper): a shell on real servers (nginx, MySQL) in ~4,000
requests, under ~20 minutes — defeating ASLR, NX, and stack canaries blind.

## Mitigation

- **Re-randomize on every fork/exec** (don't inherit ASLR layout) so the crash
  oracle yields no stable information — this is the core defense.
- Detect crash storms: a worker crashing hundreds of times per second is a
  strong BROP signature for monitoring/IDS.
- Stack canaries alone do not help (they are leaked byte-by-byte); pair with
  CFI/shadow stacks and crash-rate limiting.

## References

- [Hacking Blind (Bittau et al., IEEE S&P 2014) — PDF](https://www.scs.stanford.edu/brop/bittau-brop.pdf)
- [Blind Return Oriented Programming (BROP) — Stanford SCS](https://www.scs.stanford.edu/brop/)
- [Blind Return Oriented Programming — NCC Group](https://www.nccgroup.com/us/research-blog/blind-return-oriented-programming/)
