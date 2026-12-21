# SpectreRewind

> A contention-based covert channel for transient-execution attacks that works on a **single hardware thread** (no SMT) by issuing the receiver instructions *logically before* the transient victim code and observing functional-unit contention "from the past".

## Mechanism

!!! note
    Prior contention covert channels (port contention, execution-unit
    contention) need **simultaneous multithreading**: a spy thread on the
    sibling logical core measures contention created by the victim thread at the
    same instant. SpectreRewind removes that requirement. Its insight rests on
    how an **out-of-order core** works: micro-ops enter the Re-Order Buffer
    (ROB) in **logical program order**, but are **issued to execution units
    out of order** as their operands and the needed functional unit become
    available. A long-latency functional unit — the **floating-point division
    unit** — can only serve one consumer at a time. If the attacker places a
    chain of FP-division instructions (the *receiver*) **earlier in program
    order**, and the transiently-executed secret-dependent code (the
    *transmitter*) issues *later* in program order but contends for the **same
    FP-division unit**, then the transmitter's contention slows the receiver
    that precedes it. Because issue order is decoupled from program order, the
    receiver effectively observes a signal produced by instructions that come
    *after* it — hence "Rewind": leaking secrets to **past instructions** on a
    single thread.

## Walkthrough

The covert channel encodes one bit as "did the transient code use the FP-div
unit or not", read by timing the attacker's own earlier division chain.

1. **Set up the receiver.** Emit a dependency chain of slow FP divisions and
   record start/end timestamps around it; this chain sits earlier in program
   order.

2. **Trigger the transient transmitter.** A Spectre/Meltdown gadget transiently
   executes a secret-dependent operation that *either does or does not* issue an
   FP division.

3. **Observe contention.** If the transient code also used the division unit,
   it competed with the receiver chain for the single FP-div port, lengthening
   the receiver's measured latency:

```c
// Receiver: time a chain of FP divisions issued early in program order.
// A later (transient) division contends for the same FP-div unit and
// stretches this measured time -> one leaked bit.
double x = init;
unsigned long t0 = rdtscp_serialize();
for (int i = 0; i < CHAIN; i++) x = divisor / x;   // serial FP-div chain
unsigned long t1 = rdtscp_serialize();
sink(x);
int bit = ((t1 - t0) > CONTENTION_THRESHOLD);      // slow => transmitter divided
```

4. **Decode.** A latency above threshold decodes as a `1`; below as `0`.

??? example "Expected behavior"
    ```
    Channel type:  functional-unit contention (FP division port)
    Threads:       single hardware thread  (no SMT required)
    Direction:     receiver issued LOGICALLY BEFORE the transient transmitter
    Bandwidth:     ~100 KB/s, error rate < 0.01% (reported)
    Demonstrated:  Meltdown receiver; also inside Chrome's JavaScript engine
    ```

!!! warning
    Because it needs neither SMT nor a cache-based channel, SpectreRewind defeats
    defenses that assume the transmit/receive pair must be co-resident on sibling
    SMT threads, or that watch only Flush+Reload-style cache activity.

## Detection

Hard to detect: the channel is a single-thread timing difference on a shared
functional unit, not a cache footprint. Monitoring for tight FP-division timing
loops adjacent to speculation barriers is heuristic at best.

## Mitigation

Closing the *transient window* removes the transmitter: serialize speculation at
the gadget (`lfence`), apply speculative load hardening, and deploy the
architecture's Meltdown/Spectre fixes. Disabling high-resolution timers and
adding timing jitter raises the noise floor for the receiver but does not remove
the underlying contention.

## References

- [SpectreRewind: Leaking Secrets to Past Instructions (Fustos, Bechtel & Yun, ASHES 2020)](https://arxiv.org/pdf/2003.12208)
