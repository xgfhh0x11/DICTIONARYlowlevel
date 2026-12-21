# Pool lookaside list confusion (BlockSize corruption)

> Corrupting the `BlockSize` field in a freed chunk's `POOL_HEADER` so the kernel files (or serves) it on the wrong lookaside / free list, producing a size confusion where a small allocation is later handed back a larger region — or vice versa.

## Mechanism

!!! note
    The Windows kernel pool caches small, frequently used free chunks on **lookaside lists** (per-pool-descriptor and per-processor) indexed by the chunk's rounded size. The size is recorded in the `POOL_HEADER.BlockSize` field, expressed in **block units** (16 bytes on x64). On free, the allocator reads `BlockSize`, computes the lookaside index, and links the chunk onto the singly-linked list for that size; on a later allocation of the same size, the chunk is unlinked from that list and returned to the caller.

    The list selection therefore trusts `BlockSize` as ground truth. If an adjacent overflow or off-by-one corrupts the **`BlockSize`** of a chunk that is about to be freed, the chunk is filed on the list for the *forged* size. A subsequent allocation request matching that forged size unlinks the chunk and hands it back — but the caller, and the rest of the system's view of that memory, still treat it under its *real* size. The result is a **size confusion**: a request for size A is satisfied by a chunk that other code believes is size B, overlapping allocations or leaving slack the attacker controls. This is the pool analogue of userland heap "wrong-bin" reallocation.

    `POOL_HEADER` on x64 packs (low to high) `PreviousSize`, `PoolIndex`, `BlockSize` (each a small bitfield in block units), then `PoolType`, and a 4-byte `PoolTag`. Because `BlockSize` and `PreviousSize` are adjacent narrow fields, a single-byte/QWORD overflow into the next header is enough to change the apparent size class — which is exactly what makes this reachable from common linear-overflow bugs.

!!! warning
    Exact field widths, the lookaside-list maximum block size, and which paths use lookaside vs. the segment/LFH free lists changed substantially across Windows 7 → Windows 10/11 (segment pool, kLFH). The mechanism below is described conceptually; precise modern offsets must be confirmed against the target build's symbols before relying on them.

## Walkthrough

Reasoning at the structure level (anchored on Mandt's pool internals; representative, build-dependent):

**Conceptual `POOL_HEADER` (x64).**

```c
// Representative layout — confirm field widths against target symbols (dt nt!_POOL_HEADER)
typedef struct _POOL_HEADER {
    USHORT PreviousSize : 8;   // size of previous chunk, in 16-byte blocks
    USHORT PoolIndex    : 8;   // pool descriptor index
    USHORT BlockSize    : 8;   // THIS chunk size, in 16-byte blocks  <-- corruption target
    USHORT PoolType     : 8;   // allocation type bits
    ULONG  PoolTag;            // 4-char tag, e.g. 'enoN'
} POOL_HEADER;
```

**Corruption-to-confusion sequence.**

```text
1. Groom: place [ overflow chunk ][ victim chunk V ] adjacent (see pool-feng-shui).
2. Overflow writes into V's POOL_HEADER, changing V.BlockSize from 0x4 (0x40 bytes)
   to 0x10 (0x100 bytes).   <-- forged larger size class
3. Free V. The allocator reads BlockSize=0x10 and links V onto the 0x100 lookaside/free list.
4. Allocate size 0x100. The allocator unlinks V (it is on that list) and returns it,
   but only 0x40 bytes were ever V's real footprint.
5. The 0x100 "allocation" overlaps whatever followed V in memory -> overlapping objects.
```

??? example "Size confusion outcome (illustrative)"
    ```
    before free:   V @ X  real size 0x40   (BlockSize forged to 0x10 -> 0x100)
    after realloc: caller holds X..X+0x100, but X+0x40..X+0x100 still belongs to
                   the next live object -> attacker writes through one alias,
                   reads/executes through the other (type/size confusion).
    ```

The exploit value comes from the **overlap**: writing through the over-sized alias corrupts the neighbouring live object's header or pointers, which is then chased to a controlled callback or arbitrary write.

## Detection

- On free/alloc, validate `BlockSize` against the chunk's actual extent and against `PreviousSize` of the following chunk (safe-unlinking / header consistency checks).
- Lookaside/free-list integrity asserts in checked builds; bugchecks tagged with `BAD_POOL_HEADER` / `BAD_POOL_CALLER` on mismatched size fields.

## Mitigation

- **Pool header cookies / integrity checks** (Windows 8+) detect tampered `POOL_HEADER` fields before the chunk is relinked.
- **kLFH / segment pool** randomization and out-of-line metadata reduce reachable, predictable adjacency for the corrupting overflow.
- Safe unlinking validates list pointers, blocking the unlink primitive that would otherwise follow the confusion.

See also: [pool-feng-shui](pool-feng-shui.md), [non-paged-pool-overflow-exploitation](non-paged-pool-overflow-exploitation.md), [kernel-pool-overflow-from-restrictive-chunk-size](kernel-pool-overflow-from-restrictive-chunk-size.md), [hevd-pool-buffer-overflow-scenario](hevd-pool-buffer-overflow-scenario.md).

## References

- [Tarjei Mandt — Kernel Pool Exploitation on Windows 7 (Black Hat DC 2011, whitepaper)](https://media.blackhat.com/bh-dc-11/Mandt/BlackHat_DC_2011_Mandt_kernelpool-wp.pdf)
- [j00ru — Exploiting a Windows 10 PagedPool off-by-one (WCTF 2018)](https://j00ru.vexillium.org/2018/07/exploiting-a-windows-10-pagedpool-off-by-one/)
