# Pointer spraying

> Filling the heap with many copies of a crafted pointer (or pointer-shaped value) so that an out-of-bounds read, UAF, or dangling reference is overwhelmingly likely to land on attacker-controlled data.

## Mechanism

Pointer spraying is the pointer-oriented variant of heap spraying. Rather than spraying
shellcode bytes, the attacker mass-allocates objects whose payload is a repeated
sequence of a single crafted pointer value. The goal is statistical: when a separate
memory-corruption bug forces the program to *read a pointer* from an unknown or
partially-controlled location, the sprayed region maximizes the chance that the
dereferenced word is the attacker's chosen address.

!!! note
    Pointer spraying is a *layout/probability* technique, not a vulnerability on its
    own. It crosses no boundary by itself — it makes another primitive deterministic.
    A backstore pointer read out of bounds, a freed object re-read after UAF, or an
    uninitialized chunk consumed as a pointer all become reliable when the surrounding
    memory is saturated with one repeated value, because *any* address the bug picks
    up is the value the attacker wants. Because every sprayed copy is identical, the
    attacker need not know exactly which copy the bug touches.

## Walkthrough

High-level pattern seen in public exploits:

1. Identify the corruption primitive that will consume a pointer-shaped value: OOB read
   of a backstore pointer, [use-after-free.md](use-after-free.md), or
   read of an uninitialized [controlled-size-allocation.md](controlled-size-allocation.md).
2. Choose an allocation API the attacker can drive many times in the right size class
   (typed arrays, strings, DOM/script objects) and fill each with the crafted pointer:

   ```text
   payload = repeat(crafted_ptr, slot_size / sizeof(ptr))
   for i in range(N): alloc(payload)      // saturate the size class
   ```
3. Groom so the sprayed objects surround or replace the target region
   ([heap-grooming-feng-shui.md](heap-grooming-feng-shui.md),
   [heap-spray.md](heap-spray.md)).
4. Trigger the bug; the consumed word is now (with high probability) `crafted_ptr`,
   yielding a fake object / vtable / read-write primitive.

??? example "Why repetition beats a single overwrite"
    Hijacking one specific pointer slot risks missing the exact offset. Spraying the
    same value across an entire region removes the offset dependency: wherever the bug
    reads, it reads the same forged pointer.

!!! warning
    Allocator hardening narrows this. glibc safe-linking and PartitionAlloc pointer
    encoding mean a sprayed raw pointer may be transformed before use, so the sprayed
    value must account for the encoding — see [safe-linking-bypass.md](safe-linking-bypass.md).

## Detection

- Sudden bursts of identically-sized allocations whose contents are a repeated
  pointer-width pattern; abnormal heap growth.
- ASan/heap fuzzing surfacing the underlying OOB-read or UAF that the spray amplifies.
- Crash clustering where faulting addresses equal a single recurring sprayed value.

## Mitigation

- ASLR/high-entropy randomization defeats spraying to a *fixed* address; pointer
  encoding (safe-linking, PartitionAlloc) breaks raw sprayed pointers.
- Heap isolation / partitioning by type and guard pages reduce cross-object landing.
- Fix the root OOB-read/UAF; the spray only makes it reliable.

## References

- [Heap spraying (Wikipedia)](https://en.wikipedia.org/wiki/Heap_spraying)
- [Rethinking Misalignment to Raise the Bar for Heap Pointer Corruption (arXiv 1807.01023)](https://arxiv.org/pdf/1807.01023)
