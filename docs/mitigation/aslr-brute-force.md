# ASLR Brute Force (fork-based address guessing)

> Against a forking server, every child inherits the parent's fixed randomized layout, so an attacker can guess the ASLR base by repeatedly crashing children until one survives.

## Mechanism

!!! note "Why it works"
    ASLR re-randomizes only at `execve()`. A `fork()`ed child is a copy of the
    parent — it keeps the **same** randomized offsets. Many network daemons
    (classically Apache) fork a child per connection, so "determining the layout
    of any one of these related processes reveals that layout for all of them"
    (Shacham et al.). A crashed child does not change the surviving parent's
    layout, and the parent keeps spawning fresh children with the *same* base.

    That turns ASLR into a guessing game with a **fixed answer**: send an exploit
    hard-coded to a candidate base; if wrong the child crashes (and the server
    keeps serving), if right it executes. On 32-bit PaX the mmap offset has only
    **16 bits of entropy** — "the mapped data offset, called delta mmap, is
    limited to 16 bits of randomness" — so the search space is tiny.

    Invariant broken: *the attacker needs a probe count smaller than the entropy*,
    and a forking, non-re-randomizing, crash-tolerant target supplies exactly the
    repeated low-cost trials needed.

## Walkthrough

The original measurement (Shacham et al., against PaX-protected Apache on 32-bit
x86):

```text
Search space : 2^16 = 65,536 possible mmap bases
Worst case   : 65,536 probes
Average      : 32,768 probes
Measured     : avg 216 s, max 810 s, min 29 s to derandomize
```

Attack loop (conceptual):

```python
for guess in candidate_bases():           # iterate the 2^16 mmap offsets
    if send_exploit(target, base=guess):   # connect -> overflow -> ret to guess
        break                              # child survived & ran our payload
    # else: that child crashed; parent forks a new one with the SAME base
```

Expected behaviour: most attempts crash the forked child (connection resets);
the moment `guess` matches the inherited base, the return target is valid and the
payload runs — derandomizing ASLR with no info leak.

!!! warning "Strictly fork-inheritance, not re-exec"
    The attack depends on `fork()` **inheriting** the parent's fixed layout. If
    the server `execve()`s a fresh process per connection (re-randomizing), or
    crashes/respawns the whole parent, the base changes and brute force fails.
    64-bit ASLR with full entropy (and PIE) makes the search space impractical.

## Detection

The brute force is loud: a forking server produces a burst of child crashes
(segfaults / abnormal connection resets) before success — visible in core-dump
counts, `dmesg` segfault lines, and crash-restart telemetry.

## Mitigation

(*What stops it.*) Re-randomize per process (re-exec instead of fork-only),
full-entropy 64-bit PIE ASLR, crash-rate detection that throttles a misbehaving
client, and not running crash-tolerant forking servers with low-entropy mmap.

## References

- Shacham, Page, Pfaff, Goh, Modadugu, Boneh. *On the Effectiveness of
  Address-Space Randomization.* CCS 2004. —
  <https://hovav.net/ucsd/papers/sppgmb04.html>
