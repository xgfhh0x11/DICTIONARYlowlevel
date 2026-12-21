# HEVD Pool Buffer Overflow scenario

> Conceptual catalogue of the HackSys Extreme Vulnerable Driver pool-overflow IOCTL: an unchecked copy overruns a non-paged pool chunk into the adjacent allocation's header/contents.

## Mechanism

!!! note "The training bug"
    The HEVD pool handler allocates a fixed-size non-paged chunk
    (`ExAllocatePoolWithTag`, e.g. a 0x1F0 body that with its `_POOL_HEADER`
    fills a 0x200 bucket) and copies user data with an **unchecked length**. The
    overflow runs past the chunk into the neighbouring pool allocation,
    corrupting its `_POOL_HEADER` and/or object contents.

Because a freed chunk with an invalid `_POOL_HEADER` triggers a bugcheck,
exploitation requires *precise, header-aware* corruption — not blind smashing.
The boundary is crossed by corrupting a chosen neighbour object whose fields
grant a stronger primitive.

## Walkthrough

High-level (rootkit, h0mbre, Connor McGarr, insideyourkernel):

1. **Groom** the pool so the vulnerable chunk lands beside a chosen
   attacker-allocated neighbour (see `kernel-low-fragmentation-heap-exploitation`).
2. **Overflow** into the neighbour in a controlled way. Two classic outcomes:
   - older targets: corrupt an adjacent object header field (e.g. an Event
     object's `TypeIndex`) so a later free calls an attacker-controlled
     procedure pointer;
   - modern targets: corrupt an adjacent metadata field (e.g. a named-pipe
     `NP_DATA_QUEUE_ENTRY` size/link) to obtain arbitrary read/write.
3. **Escalate** via token theft.

## Detection

- Pool-corruption bugchecks (`BAD_POOL_HEADER`, `BAD_POOL_CALLER`).
- Driver Verifier **Special Pool** catching out-of-bounds pool writes.
- Large sprays of Event objects / named pipes followed by selective frees.
- Corrupted object-header `TypeIndex` or pool tags on freed chunks.

## Mitigation

- **NonPagedPoolNx** (non-executable pool) defeats classic exec-from-pool.
- Pool integrity checks / pool-header cookies; segment-heap/kLFH guards.
- **SMEP** + null-page mapping restrictions.
- Driver Verifier Special Pool in test; bounds-checked driver copies.

## References

- [Swimming In The (Kernel) Pool, Part 1 (Connor McGarr)](https://connormcgarr.github.io/swimming-in-the-kernel-pool-part-1/)
- [HEVD Win7 x86 Non-Paged Pool Overflow (h0mbre)](https://h0mbre.github.io/HEVD_Pool_Overflow_32bit/)
- [Windows Kernel Exploitation Part 4: Pool Feng-Shui → Pool Overflow (rootkit)](https://rootkits.xyz/blog/2017/11/kernel-pool-overflow/)
