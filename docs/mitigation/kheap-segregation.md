# kheap segregation (KHEAP_DATA_BUFFERS / KHEAP_DEFAULT / KHEAP_KEXT / KHEAP_TEMP)

> XNU partitions the kernel heap into separate namespaces so attacker-controlled data buffers can never share virtual address space with kernel objects, defeating cross-type heap grooming and UAF reallocation.

## Mechanism

!!! note "Security invariant"
    kheap segregation enforces a **data/control separation invariant**: an allocation that holds pure, attacker-influenced bytes (a `KHEAP_DATA_BUFFERS` allocation) must never be allowed to occupy the same virtual address range that previously held — or could later hold — a kernel control object containing pointers, reference counts, or type tags. By splitting the single kernel heap into distinct namespaces, XNU removes the universal precondition for the classic exploitation pattern: coercing one region of memory into being interpreted as two conflicting types.

The reason this raises the bar is that most kernel memory-corruption exploits do not corrupt a value directly; they engineer a **type confusion**. A use-after-free dangles a reference to freed object A, the attacker reclaims A's memory with object B of a different type, and a field that was a length in A is now a pointer in B (or vice versa). That reclamation step depends on freed memory being reusable by an arbitrary type. Segregation breaks the step by ensuring the most controllable reallocation primitive — a raw data buffer whose contents the attacker chooses byte-for-byte — lives in its own namespace and can never land on top of a control object.

## Walkthrough

XNU defines several kheap namespaces, each backed by its own family of `kalloc` zones:

- **`KHEAP_DEFAULT`** — the general-purpose kernel heap holding control structures: objects with pointers, counts, and type metadata.
- **`KHEAP_DATA_BUFFERS`** — allocations whose contents are pure bytes or are directly controlled from userspace (copied-in buffers, string data, arrays of raw bytes). This is the namespace that isolates the attacker's most flexible reallocation tool.
- **`KHEAP_KEXT`** — (early designs, iOS 14) separated kernel-extension allocations from the core kernel heap. Later folded back as the type-based `kalloc_type` scheme subsumed its benefit.
- **`KHEAP_TEMP`** — (early designs) intended to enforce that short-lived allocations did not outlive the syscall that created them; later removed as providing insufficient security value relative to complexity.

Two complementary properties make the split effective:

1. **Zone sequestering / virtual-address non-reuse.** Once a virtual page belongs to a zone, that VA range is not returned to a global pool for arbitrary reuse by another type. Freed-but-empty chunks retain their VA assignment, so an attacker cannot free a control object and reclaim its exact address with a data buffer.
2. **Reduced reallocation candidates.** Removing pure-data buffers from the object heap eliminates the most generic "spray anything" reallocation object, so an attacker must find a same-namespace, same-size-class object that is also useful for confusion.

!!! note "Relation to kalloc_type and pointer-array isolation"
    kheap segregation is the coarse first layer. On top of it, `kalloc_type` adds **type-based segregation within each size class**: the compiler emits a per-type "signature" (which 8-byte granules are pointers vs data), and early boot distributes signatures across a fixed set of `kalloc.type*` zones so a given type can only be reclaimed by types sharing its zone. Separately, arrays of pointers (e.g. out-of-line Mach port arrays) — historically a favourite generic reallocation object — are isolated into their own heap. See `kalloc-type.md`.

??? example "High-level bypass classes (publicly documented)"
    - **Signature collisions** in `kalloc_type`: functionally different types with identical pointer/data layouts (common in C++ inheritance) collapse into the same bucket, leaving a small set of confusion candidates.
    - **Pointers typed as data**: a field declared `uint64_t` that semantically holds a kernel pointer creates a deterministic pointer/data overlap unless annotated.
    - **Intra–data-submap corruption**: a UAF that can be steered to control a pointer field entirely within the data submap may not need to contend with object-heap segregation at all.
    - **Info-leak-assisted precomputation**: with a leak, an attacker can pre-enumerate viable same-zone replacement types and pick one at runtime, partially offsetting per-boot randomization.

## Detection

- On a research/debug build, inspect zone metadata (e.g. `zprint`, or the `kalloc.data*` / `kalloc.type*` zone names in a kernel debugger) to confirm that data and typed zones are distinct.
- Kernelcache analysis tooling can enumerate the zone tables and `kalloc_type` view/zone bindings, confirming segregation is compiled in for a given XNU build.
- Anomaly signal: allocator panics or zone-element-corruption panics raised when a corruption attempts to cross zone boundaries are an indirect indicator that segregation/sequestering is active.

## Mitigation

- Keep XNU current: segregation, `kalloc_type`, and pointer-array isolation have evolved across releases; older designs (`KHEAP_KEXT`, `KHEAP_TEMP`) were superseded by stronger type-based schemes.
- For driver/kext authors: route raw, externally-controlled byte buffers through the data namespace and never co-mingle them with structures containing pointers; annotate fields that semantically hold kernel pointers so the type signature is accurate.
- Treat segregation as one layer in defence-in-depth — combine with `read-only-after-init.md`, `strict-kernel-rwx.md`, hardware kernel-text protection (`ktrr.md`), and PAC (`arm-pointer-authentication.md`). On the newest silicon, tag-based memory safety (`memory-integrity-enforcement-enhanced-mte.md`) adds spatial/temporal checks that further constrain cross-allocation confusion.

## References

- [Towards the next generation of XNU memory safety: kalloc_type — Apple Security Research](https://security.apple.com/blog/towards-the-next-generation-of-xnu-memory-safety/)
- [xnu/osfmk/kern/kalloc.h — apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/kalloc.c)
