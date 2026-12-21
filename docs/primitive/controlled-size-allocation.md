# Controlled-size allocation

> Choosing the allocation *size* to route a chunk into a specific bin / slab cache.

## Mechanism

In ptmalloc/glibc the **size requested from `malloc` deterministically selects the
free-list** a chunk lands in when freed: small requests go to per-thread tcache and
fastbins, larger ones to smallbins, the unsorted bin, or largebins, with each bin
covering a fixed size class. An attacker who controls the size argument can
deliberately allocate and free chunks of a chosen size to populate or drain a
specific bin so a victim object lands adjacent to attacker-controlled data.

!!! note
    The kernel analogue is identical: choosing an allocation size routes the
    object into a specific `kmalloc-N` slab cache, so a UAF/overflow object can be
    made to overlap a useful target. This is the atomic building block under
    `heap-grooming-feng-shui`.

## Walkthrough

The fastbin range on x86-64 is roughly `<= 0x80` bytes of user data; tcache holds 7
entries per size class. To force a freed chunk *past* tcache into the fastbin you
first saturate tcache for that size class, then free:

```c
// saturate tcache (7 entries) for size-class 0x40
void *t[7];
for (int i = 0; i < 7; i++) t[i] = malloc(0x38);
for (int i = 0; i < 7; i++) free(t[i]);   // tcache[idx] now full

void *v = malloc(0x38);                   // request a 0x40 chunk
free(v);                                  // tcache full -> falls into fastbin
```

Picking `0x38` user bytes (chunk size `0x40`) is a *deliberate* choice: it lands in
the fastbin range. Requesting `0x418` instead would route the chunk to the unsorted
bin / a largebin. The same lever underpins `house-of-spirit`, where the fake chunk's
size field is set to `0x40` precisely so `free()` files it into a fastbin.

??? example "Verifying bin placement in pwndbg"
    ```
    pwndbg> bins
    tcachebins
    0x40 [  7]: 0x...  (full)
    fastbins
    0x40: 0x5555...010  <- our chunk fell through here
    ```

## Mitigation

Not a bug class per se — it is a primitive. Hardening that disturbs it: randomized
tcache/fastbin layout, slab randomization (`CONFIG_SLAB_FREELIST_RANDOM` in kernel),
and size-class isolation reduce reliability but do not remove the lever.

## References

- [shellphish/how2heap](https://github.com/shellphish/how2heap)
- [house_of_spirit.c (glibc_2.31)](https://github.com/shellphish/how2heap/blob/master/glibc_2.31/house_of_spirit.c)
