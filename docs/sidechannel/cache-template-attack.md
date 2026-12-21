# Cache Template Attack

> Automatically discover which cache lines of a program leak secrets — and what they leak — by profiling Flush+Reload hits against every address while triggering each event, then exploiting the learned "template" online.

## Mechanism

!!! note
    Cache attacks like Flush+Reload need to know *which* address to monitor to
    leak a given secret (e.g. which line corresponds to keystroke "e", or which
    AES T-table line corresponds to a key byte). Finding that address manually
    requires reverse-engineering the target. Cache Template Attacks **automate**
    this. The invariant: if an event `E` (a keypress, a key byte) causes the
    victim to access address `A`, then **flushing `A` and reloading it right
    after triggering `E` will show a cache hit** more often than for unrelated
    events. The **profiling phase** sweeps every address in the victim's
    mapped (shared) memory: it triggers each event, does Flush+Reload on each
    address, and records the hit ratio — producing a 2-D **template matrix**
    (events × addresses) that reveals exactly which lines are
    event-dependent. The **exploitation phase** then monitors only those
    high-signal lines online to infer events live. Because the victim binary /
    shared library is memory-mapped and shared, the attacker flushes the same
    physical lines the victim uses.

## Walkthrough

Requires shared memory with the victim (shared library, page dedup), as
Flush+Reload does.

1. **Profiling — build the template.** For each event, trigger it and
   Flush+Reload across the address range:

```c
// For every candidate address, measure P(hit | event) via Flush+Reload.
for (uintptr_t a = base; a < base + maplen; a += 64) {
    int hits = 0;
    for (int i = 0; i < N; i++) {
        flush((void*)a);
        trigger_event(EVENT);          // e.g. inject a keypress
        if (reload_time((void*)a) < HIT_THRESHOLD) hits++;
    }
    template[EVENT][a] = (double)hits / N;   // build the event x address matrix
}
```

2. **Pick exploitable lines.** Addresses whose hit-ratio spikes for exactly one
   event are the leak points.

3. **Exploitation.** Online, monitor only those lines; a hit reveals the live
   event (keystroke logging, AES key-byte recovery, etc.).

??? example "Expected results (Gruss, Spreitzer, Mangard)"
    ```
    Phase 1:  automated profiling -> (event x address) template matrix
    Phase 2:  monitor only leaking lines for live inference
    Demos:    keystroke / keylogging timing, AES T-table key recovery
    Underlying primitive: Flush+Reload on shared, inclusive LLC
    Generic:  no prior knowledge of the target's internals required
    ```

## Detection

Detect heavy `clflush` + reload loops (performance counters on cache
flushes/misses); unusual cross-process access to shared library pages.

## Mitigation

Disable memory deduplication / page sharing to remove the shared-line
prerequisite; constant-time, table-free crypto (AES-NI); restrict `clflush`
and high-resolution timers; cache partitioning and KASLR-style randomization of
sensitive code layout.

## References

- [Cache Template Attacks: Automating Attacks on Inclusive Last-Level Caches (USENIX Security 2015)](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/gruss)
- [cache_template_attacks source (IAIK/TU Graz)](https://github.com/IAIK/cache_template_attacks)
