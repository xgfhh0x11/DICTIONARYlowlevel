# Use-after-free heap grooming

> Shape the allocator so that a freed object is reclaimed by an attacker-controlled allocation of the same size class — turning a dangling pointer into controlled contents or a type confusion, rather than relying on whatever stale data happened to remain.

## Mechanism

!!! note "Invariant abused: allocators reuse freed memory by size class, and freeing does not invalidate aliases to it"
    When an object is `free()`d, its backing memory returns to a free list keyed
    by size class (tcache/fastbin in glibc, size-class slabs in jemalloc, the LFH
    bucket in Windows). The allocator's contract is *first/best-fit reuse*: the
    next allocation request of a matching size is very likely to be handed the
    exact chunk just freed, and the bytes are **not** zeroed. If the program
    still holds a pointer to the freed object (a [dangling
    pointer](dangling-pointer.md)), that pointer now aliases
    whatever the attacker placed in the reclaiming allocation.

    *Grooming* is the deliberate engineering of this race-free reuse. Rather than
    hoping stale data is useful, the attacker:

    - frees the victim object, then **immediately reallocates** an object of the
      same size class they fully control (the classic *free-then-realloc*), so
      the dangling pointer reads attacker-chosen bytes; or
    - pre-arranges *adjacent placement* — allocating/freeing in a pattern that
      forces the victim and a controlled object to land contiguously or to
      overlap — so a subsequent operation through the dangling pointer corrupts a
      neighbor of known type.

    The boundary crossed is **temporal**: the language considers the object dead,
    but the allocator and the still-live alias disagree about its lifetime, and
    the attacker controls who wins the reuse.

## Walkthrough

High-level reproduction following public UAF exploitation material (e.g.
Will's Root heap series, BlackHat "Use-After-Use-After-Free").

1. **Profile the size class.** Determine the byte size of the victim object so a
   reclaiming allocation lands in the same bin. In C++/COM targets this is the
   object including its vtable pointer; in kernel targets it is the kmalloc/slab
   cache size.

2. **Free the victim, keep the alias.** Trigger the bug so the object is freed
   while a usable reference (dangling pointer, stored handle, vtable dispatch
   site) remains.

3. **Reclaim with controlled contents.** Allocate a same-size object whose bytes
   the attacker fully controls — often a string/buffer copied verbatim. Because
   the allocator reuses the just-freed chunk, the dangling pointer now points at
   attacker bytes.

```text
free(victim)                 // chunk -> free list (size class N)
alloc(N, attacker_bytes)     // allocator returns the SAME chunk
use(dangling_ptr)            // dispatch/read/write through controlled bytes
```

4. **Convert to a primitive.** If the reused object is dereferenced as a typed
   object (its first qword treated as a vtable / function pointer), the attacker
   has a controlled indirect call (type confusion). If only fields are read, the
   attacker forges length/pointer fields to build read/write primitives.

??? example "Adjacent-placement variant"
    Instead of replacing the victim itself, the attacker grooms the heap so a
    *controlled* object is placed immediately before/after the victim, then uses
    a UAF write (or an overflow from the controlled object) to corrupt the
    victim's type-defining fields. This pairs with
    [heap feng shui](heap-grooming-feng-shui.md) and
    [allocation-primitive shaping](allocation-primitive-shaping.md)
    to make the layout deterministic.

!!! warning "Determinism is the whole game"
    Reliability comes from defragmenting the relevant bin first (drain
    look-aside/tcache, spray to a steady state) so the reclaiming allocation is
    guaranteed to hit the freed chunk. Noise from unrelated allocations is the
    main failure mode.

## Detection

- **Sanitizers in CI:** AddressSanitizer's quarantine + redzones reliably flag
  `heap-use-after-free`; MemorySanitizer/Valgrind catch reads of reclaimed
  memory. GWP-ASan / MTE (ARM) catch a sampled fraction in production.
- **Allocation telemetry/anomalies:** a free immediately followed by a same-size
  allocation whose contents are then dispatched as a vtable, or unusually
  regular alloc/free spray patterns ("grooming churn"), are behavioral signals.
- **Crash forensics:** indirect calls through a pointer whose target sits in a
  data/heap region (not code), faulting in object dispatch right after a free, is
  a UAF-reclaim signature in cores/EDR backtraces.
- Fuzzing under ASan is the highest-yield way to surface the root-cause UAF
  before it is weaponized.

## Mitigation

- **Hardened allocators / delayed reuse:** quarantine and randomized reuse
  (GWP-ASan, Scudo, hardened_malloc, kernel `SLAB_FREELIST_RANDOM` /
  `init_on_free`, type-isolated kmem caches) break the deterministic same-bin
  reclaim this technique depends on.
- **Memory tagging (ARM MTE):** tags the freed chunk so a stale alias faults on
  use, neutralizing the dangling pointer regardless of who reclaims it.
- **Source hygiene:** set pointers to `NULL` after free, use smart
  pointers/`unique_ptr`, RAII, and reference counting to remove the dangling
  alias; compile with `-fsanitize=address` in testing.
- **Isolation:** separate-heap / per-type partitioning (as in modern browsers)
  prevents a controlled allocation of one type from reclaiming a freed object of
  another.

## References

- [Will's Root — Heap Exploitation Part 1: Use After Free](https://www.willsroot.io/2019/03/heap-exploitation-part-1-use-after-free.html)
- [BlackHat EU-16 — Use-After-Use-After-Free: Exploit UAF by Generating Your Own](https://www.blackhat.com/docs/eu-16/materials/eu-16-Wen-Use-After-Use-After-Free-Exploit-UAF-By-Generating-Your-Own-wp.pdf)
- [Unit 42 — Is It the Beginning of the End For Use-After-Free Exploitation?](https://unit42.paloaltonetworks.com/beginning-end-use-free-exploitation/)
