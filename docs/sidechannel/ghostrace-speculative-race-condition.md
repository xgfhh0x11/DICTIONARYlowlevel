# GhostRace (Speculative Race Condition / SCUAF)

> Speculatively bypass a synchronization primitive's conditional branch so two contexts enter the same critical section on the transient path, turning a benign locked section into a Speculative Concurrent Use-After-Free.

## Mechanism

!!! note "Why it works"
    Common synchronization primitives — mutexes, spinlocks — gate their critical
    section with a **conditional branch** ("is the lock free?"). Like any
    conditional branch, that gate can be **mispredicted** and the CPU will
    **transiently execute past it** (a Spectre-v1-style bounds/condition bypass).

    GhostRace's invariant — *Speculative Race Conditions (SRC)*:

    - **Leak/primitive:** by mistraining the lock's branch predictor, the
      attacker makes the victim **speculatively enter a critical region it
      believes is mutually excluded**, while another context is also inside.
      Architecturally the lock holds; *microarchitecturally* the mutual-exclusion
      invariant is violated, creating a **Speculative Concurrent Use-After-Free
      (SCUAF)** — a freed object is transiently used.
    - **Transmit/decode:** the speculative UAF dereference encodes freed-object
      contents into a cache covert channel ([Flush+Reload](flush-reload.md)),
      leaking kernel memory.

    To make the otherwise tiny speculative window **practically exploitable**,
    GhostRace stalls the victim at the precise moment a dangling pointer forms by
    **storming Inter-Processor Interrupts (IPIs)** (related CVE-2024-26602),
    widening the race window arbitrarily — analogous to interrupt-based race
    widening but on the speculative path.

## Walkthrough

Conceptually, the attacker mistrains the lock branch and races the freeing path:

```c
// Conceptual SCUAF: speculatively re-enter a "locked" critical section.
// (Architecturally safe; the violation is transient.)
if (try_lock(&m)) {            // branch mistrained to predict "acquired"
    // ARCH: only one context here. SPEC: a second context transiently enters.
    obj = shared_ptr;          // shared_ptr concurrently freed by the racer
    leak = obj->secret;        // speculative use-after-free read
    (void)probe[leak * 4096];  // encode into cache covert channel
}
// IPI storm pins the victim at the free() moment to widen the window.
```

A Flush+Reload over `probe` recovers the leaked byte; the PoC leaked kernel
memory at roughly 12 KB/s with Spectre-class reliability.

??? example "Expected outcome (conceptual)"
    ```text
    without IPI widening : window too small, rare leaks
    with IPI storm       : reliable transient UAF reads -> ~12 KB/s kernel leak
    ```

## Mitigation

- Add a **serializing `lfence`** in the affected synchronization primitives so
  the conditional branch cannot be transiently bypassed (~5% overhead reported).
- **IPI rate-limiting** partially blunts the window-widening step.

## References

- [GhostRace — VUSec project page (CVE-2024-2193)](https://www.vusec.net/projects/ghostrace/)
- [GhostRace — VUSec project page (mirror)](https://vusec.net/projects/ghostrace/)
