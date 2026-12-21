# kalloc zone grooming

> Conceptual catalogue of XNU (iOS/macOS) kernel heap grooming: shaping the `kalloc`/`zalloc` zones so a memory-safety bug becomes deterministic.

## Mechanism

!!! note "What it does and does not do"
    XNU's `kalloc` allocator is built on the `zalloc` zone allocator, which
    buckets allocations by size into independent zones (`kalloc.16`,
    `kalloc.256`, ...). Grooming does **not** itself cross a security boundary —
    it is the *shaping* step that makes an existing overflow / UAF / type
    confusion reliable, by controlling which object lands adjacent to (or
    reoccupies) the corrupted slot.

## Walkthrough

High-level (Project Zero "survey of recent iOS kernel exploits", Azeria Labs):

1. **Drain the freelist.** Allocate many objects of the target size so `zalloc`
   carves fresh, contiguous pages.
2. **Shape with placeholders + selective frees.** Use a pattern of allocations
   and frees so a chosen *victim* sits immediately after the vulnerable object
   (overflow) or reoccupies a just-freed slot (UAF/type confusion). Common groom
   vehicles: Mach OOL message port arrays, `IOSurface` buffers, pipe buffers.
3. **Manage zone GC.** Zone garbage collection can reclaim all-free chunks and
   move memory between zones, so attackers either avoid triggering it or
   deliberately force it (historically `mach_zone_force_gc`, later via port
   destruction / socket pressure) to consolidate before corrupting.

## Detection

- Largely invisible on-device pre-corruption; signals are *consequences*:
  kernel panics with zone freelist / element-poisoning / `zone_require`
  violation logs.
- Anomalous high-rate allocation of port arrays or IOSurfaces.
- Panic-log triage: zone name and poisoned-pattern bytes in the panic.

## Mitigation

- Freelist randomisation, element poisoning, freelist canaries.
- `zone_require` (validates an object came from its expected zone — defeats fake
  objects); per-CPU / sequestered zones.
- `kalloc_type` type-segregated allocations break cross-type reallocation
  grooming.
- PAC / PPL / KTRR limit what a successful groom-plus-corrupt can ultimately
  achieve (see `kernel-task-port`).

## References

- [A survey of recent iOS kernel exploits (Brandon Azad, Project Zero)](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [Grooming the iOS Kernel Heap (Azeria Labs)](https://azeria-labs.com/grooming-the-ios-kernel-heap/)
