# String-Oriented Programming

> Use a format-string vulnerability not just for a single read/write but as an automated engine that injects a code-reuse dispatcher and chains existing gadgets — even when ASLR, DEP, and canaries are all enabled.

## Mechanism

!!! note "The invariant"
    A format-string bug (untrusted data reaching a `printf`-family format argument) gives an attacker a *general* memory-read and memory-write primitive: `%n`/`%hn` write, positional specifiers (`%7$p`) read arbitrary stack/pointer-chased memory (see [`format-string-bug`](format-string-bug.md)). Each defense is read or written *through the same bug*: canaries are leaked before they are checked, ASLR is defeated by leaking live pointers, and DEP is irrelevant because no new code is executed.

    String-Oriented Programming (SOP), introduced by Mathias Payer and Thomas R. Gross (*"String Oriented Programming: When ASLR is not Enough"*, PPREW'13 / 28C3), generalizes this into a code-reuse attack. Rather than hand-crafting one payload, SOP uses static program analysis to locate gadgets in the existing binary and uses the format-string write primitive to **inject a dispatcher** (a jump-oriented-programming-style sequencer) that chains those gadgets. The format string becomes a tiny "program" that assembles arbitrary computation out of code already present — turning a hard-to-exploit intrusion vector into reliable arbitrary code execution.

## Walkthrough

High-level, following the public PPREW'13 paper. SOP composes three capabilities all derived from the one format-string bug:

1. **Disclosure** — positional read specifiers leak the stack canary and library/text pointers, collapsing ASLR and canary protection.
   ```c
   // attacker-supplied format string
   "%9$p.%11$p"   // leak a canary and a libc pointer in one shot
   ```
2. **Write** — `%n`-family specifiers write attacker-chosen values to attacker-chosen addresses (the number of characters printed becomes the value).
3. **Dispatch** — the writes plant a dispatcher plus a gadget table in static (non-randomized) memory; the dispatcher walks the table, invoking each gadget in turn, passing state through registers/memory — analogous to a [`data-oriented-programming`](data-oriented-programming.md) / JOP loop.

??? example "Why 'when ASLR is not enough'"
    The paper's threat model is a target with **weak ASLR + DEP + stack canaries** simultaneously. SOP shows that a single format-string bug is sufficient to bypass all three at once because every check is mediated by data the bug can read or write. The static-analysis step means the chain is *constructed automatically* rather than by trial and error, which is what elevates it from a one-off format-string exploit to a programming model.

The result is arbitrary code execution built entirely from in-binary gadgets, requiring no injected executable code and tolerating the standard defense stack of its era.

## Detection

- Format strings containing `%n`/`%hn`/`%hhn` or unusually high positional indices (`%30$p`) in untrusted input are the core signal — log and alert on them at the application/WAF layer.
- Repeated `printf`-family calls whose format argument originates from network/user input, especially producing many out-of-range stack reads, show up in dynamic taint tracking.
- Anomalous writes to static/`.data` regions followed by indirect control transfers through those regions (dispatcher behaviour) are observable to CFI-aware EDR.

## Mitigation

- **`-Wformat -Wformat-security` / `-Werror=format-security`** at compile time rejects non-literal format strings; treat all format-string warnings as build-breaking.
- **[FORTIFY_SOURCE](../mitigation/fortify-source.md)** restricts `%n` in writable format strings (`_FORTIFY_SOURCE` refuses `%n` in a format string located in writable memory).
- **[Clang CFI](../mitigation/clang-cfi.md)** / control-flow integrity disrupts the dispatcher's indirect jumps; **[ASLR](../mitigation/address-space-layout-randomization.md)** of static regions (full PIE) removes the fixed dispatcher/table home the technique relies on.
- The durable fix is eliminating the bug class: never pass untrusted data as a format string.

## References

- [Payer & Gross, *String Oriented Programming: When ASLR is not Enough* (PPREW'13, PDF)](https://nebelwelt.net/files/13PPREW.pdf)
- [String Oriented Programming — ACM (PPREW'13)](https://dl.acm.org/doi/10.1145/2430553.2430555)
- [28C3: String Oriented Programming (talk)](https://fahrplan.events.ccc.de/congress/2011/Fahrplan/events/4817.en.html)
