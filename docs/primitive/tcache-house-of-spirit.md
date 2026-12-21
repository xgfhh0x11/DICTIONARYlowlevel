# tcache house of spirit

> Free a pointer into a fake chunk you control whose size falls in the tcache range, so the next same-size `malloc` returns your forged region.

## Mechanism

!!! note
    The tcache free path in `_int_free` is dramatically shorter than the
    fastbin/smallbin path. For a chunk whose size maps to a valid tcache index,
    glibc validates the *current* chunk's alignment and (since 2.29) its `key`,
    then calls `tcache_put` — **without checking the next chunk's size or
    `PREV_INUSE` bit**. As the how2heap note puts it:

    > "`tcache_put` is called without checking if next chunk's size and
    > prev_inuse are sane."

    Contrast the legacy [house of spirit](house-of-spirit.md) against the
    fastbin, which *does* require a sane following chunk so the fastbin
    consolidation/size checks pass. On the tcache path you therefore only need
    **one** forged size field: set `fake_chunk->size` into the tcache band and
    `free()` a pointer into your buffer. The freed "chunk" is pushed onto the
    tcache freelist and reissued on the next request.

The only constraints on the fake size: it must fall in the tcache category
(`chunk.size <= 0x410`; malloc arg `<= 0x408` on x64), and the mmapped /
non-main-arena flag bits must be clear. The `PREV_INUSE` low bit is ignored for
tcache. The data region the freed pointer refers to must be **16-byte aligned**.

## Walkthrough

From shellphish how2heap `tcache_house_of_spirit.c` (glibc 2.35):

```c
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

int main() {
    setbuf(stdout, NULL);

    malloc(1);                          // force tcache setup

    unsigned long long *a;              // attacker-controlled pointer
    unsigned long long fake_chunks[10] __attribute__((aligned(0x10)));

    // forge the size field. 0x40 -> tcache; PREV_INUSE bit is ignored,
    // but IS_MMAPPED (2nd lsb) and NON_MAIN_ARENA (3rd lsb) must stay clear.
    fake_chunks[1] = 0x40;              // chunk.size

    a = &fake_chunks[2];               // points at the fake chunk's user data (16-byte aligned)

    free(a);                           // pushes the fake chunk into tcache[0x40]

    void *b = malloc(0x30);            // 0x30 -> rounds to 0x40 -> returns the fake chunk
    printf("malloc(0x30): %p\n", b);
    assert((long)b == (long)&fake_chunks[2]);
}
```

**Expected output:** `malloc(0x30)` prints the address of `&fake_chunks[2]`,
and the assert holds — `malloc` returned the attacker-controlled region.

In a real bug, `fake_chunks` is a region you can write (a global, a stack buffer
reachable via the freed pointer, or another heap object) and `a` is the pointer
the program is tricked into `free()`-ing. Once `malloc` returns your forged
region, you have an allocation overlapping memory you wanted to control.

!!! warning
    The malloc request size must round to the **same internal size** you wrote
    (`0x30`–`0x38` → `0x40` on x64). The data pointer must be 16-byte aligned or
    `tcache_get`'s `aligned_OK` check (`malloc(): unaligned tcache chunk
    detected`) fires. On glibc 2.29+ no `key` is present in a freshly forged
    chunk, so the double-free check passes harmlessly — but if your fake region
    happens to contain `tcache_key`, the free will scan the bin.

## Mitigation

- glibc's tcache free path deliberately skips next-chunk validation for speed,
  so the technique survives on current glibc; the forged-size requirement is the
  only structural constraint.
- `aligned_OK` (2.30+) forces 16-byte alignment of forged chunks.
- The dependency is an attacker-controlled `free()` target plus a writable size
  field; preventing the bogus free (correct pointer provenance / hardened
  allocators) is the real fix.

## References

- [tcache_house_of_spirit.c (shellphish/how2heap, glibc_2.35)](https://github.com/shellphish/how2heap/blob/master/glibc_2.35/tcache_house_of_spirit.c)
- [glibc 2.35 malloc/malloc.c — tcache free path / tcache_get aligned_OK](https://raw.githubusercontent.com/bminor/glibc/glibc-2.35/malloc/malloc.c)
