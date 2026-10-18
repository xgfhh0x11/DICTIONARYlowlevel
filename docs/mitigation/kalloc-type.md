# kalloc_type

> XNU/iOS type-based kernel-heap zone segregation that constrains use-after-free reallocation by isolating allocations of incompatible memory-layout signatures.

## Mechanism

!!! note "Security invariant"
    `kalloc_type` enforces that a freed object can only be reallocated by another
    object whose **memory-layout signature is compatible** with it. The classic
    UAF/type-confusion primitive — "free object A, then spray object B of the same
    size so B's data lands where A's freed pointer still points" — depends on A and
    B sharing a heap zone. By binding each allocation to a zone derived from its
    **type's pointer/data layout** rather than only its size, `kalloc_type` shrinks
    the set of types an attacker can use to reclaim a dangling object to a small,
    randomized, layout-compatible subset. This raises the bar because the attacker
    can no longer guarantee that controlled data (e.g. an `OSData` blob) lands
    adjacent to or overlapping a sensitive object (e.g. a task) of the same size.

The feature is a heap *segregation* hardening, complementary to freelist
randomization and pointer-array isolation. It does not stop the bug; it removes
the reliable groom that turns the bug into a controllable type confusion.

## Walkthrough

At a high level, drawn from Apple's public write-up and the open-source XNU
`kalloc.c`:

1. **Compile-time type signatures.** A compiler builtin
   (`__builtin_xnu_type_signature`) emits, per allocation type, a per-8-byte-granule
   classification — pointer, data, or signed/PAC pointer. These signatures are
   recorded in `kalloc_type_view` records placed in a dedicated kernel section.
2. **Boot-time zone assignment.** During boot, the runtime clusters types by
   signature within each size class and distributes the signature groups across a
   fixed budget of zones using a *randomized, evenly distributed* assignment. Types
   with identical signatures may share a zone; the bucket membership is randomized
   per boot, so layout is not deterministic across devices/boots.
3. **Sequestering.** Virtual address ranges stay bound to their originating zone
   even after physical pages are reclaimed by zone garbage collection. A freed
   virtual address is therefore not re-served to a different zone, blocking
   cross-zone (cross-type) reallocation.
4. **Pointer-array isolation.** Arrays of pointers are routed to their own kheap
   (see `pointer-array-isolation.md`) because pointer arrays are an especially
   powerful exploitation primitive; variable-length allocations follow constrained
   header/element patterns.

??? example "Publicly documented bypass classes"
    Apple's own analysis enumerates residual weaknesses, so these are defensive
    awareness items, not a recipe: **signature collisions** (many types share a
    signature group, so some same-layout reallocation remains possible);
    **hidden pointers in data fields** (a pointer-typed value declared as a plain
    integer evades reclassification unless annotated); **weaker isolation of pure
    data submaps**; and **remaining pointer/data unions**. Each leaves a narrow
    set of compatible reclaim types rather than the previous wide-open same-size
    groom.

## Detection

- **Source/version check:** `kalloc_type` shipped with iOS 15 and expanded in
  later releases; presence of `kalloc_type_view` / `KALLOC_TYPE_*` symbols and the
  dedicated `__DATA_CONST` type-view section in a kernelcache indicates the feature.
- **Runtime behavior:** type-confused reallocation attempts that previously
  succeeded now land in a different zone or hit sequestered virtual ranges, which
  on a research device manifests as allocation failures or unexpected panics rather
  than silent overlap.
- **Telemetry:** kernel panics referencing zone/element-type mismatches or
  freelist corruption checks are signals that segregation invariants were violated.

## Mitigation

- Treat `kalloc_type` as one layer; pair it with **freelist randomization**
  (`slab-freelist-randomization.md`), **pointer-array isolation**
  (`pointer-array-isolation.md`) and broader **kheap segregation**
  (`kheap-segregation.md`).
- For driver/kext authors: annotate pointer-bearing fields so the compiler can
  classify them correctly; avoid declaring pointers as opaque integers.
- Keep devices on current OS versions, since Apple has progressively widened
  `kalloc_type` coverage and tightened the union/data-field gaps.
- Combine with control-flow and pointer-integrity mitigations (PAC) so that even a
  surviving overlap is harder to convert into control-flow hijack.

## References

- [Towards the next generation of XNU memory safety: kalloc_type — Apple Security Research](https://security.apple.com/blog/towards-the-next-generation-of-xnu-memory-safety/)
- [xnu/osfmk/kern/kalloc.c — apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/kalloc.c)
- [Heap Hardening — The iPhone Wiki](https://www.theiphonewiki.com/wiki/Heap_Hardening)
