# Atomicity violation

> A code region assumed to run uninterrupted is interleaved by another thread, breaking an invariant across multiple accesses to shared state.

## Mechanism

!!! note
    Per Lu, Park, Seo & Zhou, *"Learning from Mistakes"* (ASPLOS 2008), an
    atomicity-violation bug is one where *"the desired atomicity of a code
    region is violated; i.e., the unserializable interleaving of memory
    accesses from multiple threads."* The programmer assumed a check-and-use
    (or read-modify-write) region was indivisible, but it is not, so a
    concurrent thread mutates the shared state in the gap — producing an
    interleaving with no equivalent serial execution.

MITRE CWE-362 codifies the two properties whose violation creates the race:
**Atomicity** — *"no other thread or process can concurrently execute the same
sequence of instructions … against the same resource"* — and **Exclusivity**.

!!! warning
    Distinguish from an **ordering violation**: there the *relative sequence*
    between two accesses is flipped (e.g. use-before-init), fixed with a
    condition variable. An atomicity violation is a region that should be
    *indivisible getting split/interleaved*, fixed by widening a lock to cover
    all accesses.

## Walkthrough

The canonical MySQL `proc_info` atomicity violation:

```c
// Thread 1                              // Thread 2
if (thd->proc_info != NULL) {
                                         thd->proc_info = NULL;   // interleaves here
    fputs(thd->proc_info, ...);   // NULL-deref crash
}
```

Expected behavior: the check-then-use is assumed atomic, but Thread 2 nulls
the pointer in the gap → NULL dereference / crash. In an exploitation context
the freed/swapped object can be controlled, turning the violated invariant
into a [use-after-free](use-after-free.md) or
[double-fetch TOCTOU](time-of-check-time-of-use.md).

Fix — make the check-and-use genuinely atomic:

```c
pthread_mutex_lock(&m);
if (thd->proc_info) fputs(thd->proc_info, f);   // both accesses under one lock
pthread_mutex_unlock(&m);
// Thread 2 also takes &m before writing proc_info
```

## Detection

- Dynamic race detectors: ThreadSanitizer (TSan), Helgrind/DRD.
- Atomicity-specific tools (AVIO, atomizer) infer intended atomic regions and
  flag unserializable interleavings.

## Mitigation

- Cover *all* accesses to the shared invariant with the same lock; do not lock
  only the check.
- Use atomic types / `compare_exchange` for read-modify-write counters.
- Snapshot shared data into a local before a multi-step decision.

## References

- [CWE-362: Race Condition (MITRE)](https://cwe.mitre.org/data/definitions/362.html)
- [OSTEP Ch.32: Concurrency Problems (reproduces Lu et al. definitions)](https://pages.cs.wisc.edu/~remzi/OSTEP/threads-bugs.pdf)
- [Learning from Mistakes (Lu, Park, Seo, Zhou — ASPLOS 2008)](https://dl.acm.org/doi/10.1145/1353535.1346323)
