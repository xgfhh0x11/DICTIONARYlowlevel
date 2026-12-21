# Heap spray

> Filling the heap with many copies of controlled data/objects so a corruption primitive reliably hits attacker bytes.

## Mechanism

Heap spraying does not itself exploit a bug — it "attempts to put a certain sequence of
bytes at a predetermined location in the memory of a target process," adding "a large
amount of order to compensate" for layout unpredictability so a corruption primitive
reliably lands on attacker-controlled bytes.

!!! note
    Historically (browser/userland) the sprayed bytes doubled as a NOP sled plus shellcode.
    Modern kernel exploitation sprays the **slab allocator** to reclaim a freed object: on
    `kmalloc()` the allocator returns recently-freed memory, so allocating a same-size
    object with controlled contents overwrites the vulnerable freed object.

## Walkthrough

**Userland/browser (historical):** sprays were "commonly implemented in JavaScript and
spray the heap by creating large strings," concatenating a value repeatedly. The repeated
word `0x0c0c0c0c` on x86 acts both as a valid jump address and as a NOP-equivalent, so
landing anywhere in the spray flows into shellcode.

**Kernel/slab (modern UAF reclaim):** because the allocator buckets by size ("any
allocation request between 33 and 64 bytes … is satisfied from the 64-byte bucket"), the
attacker sprays many same-size objects with controlled data to reclaim a freed slot — e.g.
via `msgsnd()`, `setxattr`, or `sendmsg` ancillary data.

```c
/* reclaim a just-freed kmalloc-64 object */
for (int i = 0; i < N; i++)
    msgsnd(qid[i], &ctrl, CTRL_SZ, 0);   /* ctrl payload overwrites the freed object */
```

## Detection

KASAN reports the underlying UAF/OOB; spraying itself is ordinary allocation traffic and
largely undetectable in isolation. Slab-quarantine / KASAN delayed-free perturbs the timing
that spraying depends on.

## Mitigation

Kernel slab quarantine (`CONFIG_SLAB_QUARANTINE`) holds freed allocations so they "can't be
instantly reallocated," optionally zeroing reclaimed memory. Randomized / per-call-site
kmalloc buckets (kernel 6.6 split each bucket 16 ways, picking a random bucket per call
site) and dedicated `kmem_buckets_create()` segregate user-controllable allocations.
Userland: ASLR/DEP defeat the historical NOP-sled-to-shellcode model.

## References

- [Heap spraying (Wikipedia)](https://en.wikipedia.org/wiki/Heap_spraying)
- [Break heap spraying needed for exploiting use-after-free (LWN.net)](https://lwn.net/Articles/832977/)
- [Per-call-site slab caches for heap-spraying protection (LWN.net)](https://lwn.net/Articles/965837/)
