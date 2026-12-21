# Generalized BROP Stop/Found-Gadget Scan

> Blind ROP: remotely scanning an unknown server binary with a crash-vs-hang oracle to discover "stop" gadgets and useful gadgets without ever having a copy of the binary.

## Mechanism

Blind Return-Oriented Programming (BROP), from Bittau, Belay, Mashtizadeh, Mazières and Boneh, "Hacking Blind," IEEE S&P 2014 (Oakland), is a *bypass*: it builds a working remote exploit against a stack-overflow-vulnerable network service when the attacker has neither the binary nor the source. It targets services that fork-and-restart on crash without re-randomizing (the child inherits the parent's ASLR layout), turning each request into a single probe of one guessed address.

!!! note "Invariant broken"
    BROP defeats the assumption behind ASLR + no-binary-disclosure: that an attacker cannot find gadgets without reading the text. By using the server's own crash/no-crash behavior as an oracle, the address space is searched one byte-pattern at a time, so the unknown, randomized layout is reconstructed remotely instead of read.

The classification primitive is a **stop gadget**: an address that, when returned into, leaves the connection *hung* (blocking, e.g. an infinite loop or a path that keeps the socket open) rather than *crashing*. Three observable outcomes drive the search: the request **crashes** (bad address / fault), **hangs** (hit something that blocks — candidate stop gadget), or returns normally.

## Walkthrough

The attack proceeds in phases, each layered on the previous:

1. **Stack reading.** Overwrite the saved return address one byte at a time and observe crash vs no-crash to recover the stack canary, then the saved frame pointer and return address — exposing a known text address and giving a working overflow that survives the canary. (See `stack-reading` and `byte-by-byte-canary-brute-force`.)
2. **Find a stop gadget.** Scan candidate addresses; one that makes the connection hang (instead of crash) is a stop gadget. It becomes the "sentinel" used to tell whether a probed gadget executed cleanly.
3. **Scan for the BROP gadget.** Lay out the stack as `[probe_addr][stop or trap][stop or trap]...` and watch behavior. The BROP gadget (a `pop rbx; pop rbp; pop r12..r15; ret` style sequence that pops six values) is identified by its distinctive signature: entering it at successive offsets pops progressively fewer items. By interleaving traps and stop gadgets and checking which combinations hang vs crash, a candidate is confirmed.

??? example "Probe layout (conceptual)"
    ```text
    saved_ret -> [ probe ] [ stop ] [ trap ] [ trap ] [ trap ] [ trap ] [ trap ] [ stop ]
                    |          |
                    |          +-- if probe pops N words, the (N+1)th slot is "executed":
                    |              place a stop there to get a hang, a trap to get a crash.
                    +-- candidate gadget under test
    # crash  -> bad guess
    # hang   -> probe consumed the expected number of words (matches signature)
    ```

4. **Find a call into the PLT / a write.** With register-control gadgets known, find `write`/`dup2`/`puts` in the PLT and use them to dump the binary over the existing socket — now the attacker *has* the binary and can finish with conventional ROP (a full shell in roughly 2,000–4,000 requests in the paper's Braille tool).

!!! warning "Defensive note"
    This is a bypass technique documented for detection and mitigation. The decisive enabler is a fork-server that restarts without re-randomizing; re-execing (full re-randomization on restart) and crash-rate alerting both blunt it.

## Detection

A BROP run produces a flood of crashes/restarts of the same service from one peer, plus many connections that hang. Crash-loop monitoring, per-source connection-rate limits, and alerting on repeated SIGSEGV from a worker are strong signals.

## Mitigation

Re-randomize on every restart (full `exec` rather than bare `fork`), so child layouts differ; deploy stack canaries that re-randomize per process; rate-limit or temporarily ban sources that trigger repeated crashes.

## References

- [Hacking Blind (BROP) — Bittau et al., IEEE S&P 2014 (PDF)](https://www.scs.stanford.edu/brop/bittau-brop.pdf)
- [Blind Return Oriented Programming (BROP) — Stanford project page](https://www.scs.stanford.edu/brop/)
- [Hacking Blind — IEEE S&P 2014 proceedings (ACM DL)](https://dl.acm.org/doi/10.1109/SP.2014.22)
