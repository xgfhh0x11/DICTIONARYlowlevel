# House of Einherjar

> Off-by-null backward consolidation: clearing PREV_INUSE and forging prev_size to coalesce a chunk into an attacker-controlled fake chunk.

## Mechanism

An off-by-one / off-by-null overflow clears the **PREV_INUSE bit** of the next chunk's size
field, making the allocator believe the preceding chunk is free. On `free()` this triggers
**backward consolidation**: malloc computes the previous chunk as
`chunk_at_offset(p, -((long) prev_size))`, using an attacker-controlled `prev_size`. This
lets the consolidated chunk land on a fake chunk, yielding an arbitrary (overlapping)
allocation.

!!! note
    Origin: Hiroki Matsukuma, 2016. Demonstrated in shellphish how2heap across glibc
    2.23–2.39. The self-referential `fd = bk = &fake` trick is what evades the classic
    `unlink` fd/bk validation.

## Walkthrough

With chunks `a` (attacker-controlled), `b`, `c`:

```c
a[2] = a; a[3] = a;          // fake chunk: fd = bk = &fake, passes unlink checks
// set fake chunk size to match the forged prev_size
b[real_b_size] = 0;          // off-by-null: clears c's PREV_INUSE
// write forged prev_size into b's trailing prev_size slot
//   = distance from c back to the fake chunk
free(c);                     // consolidates backward onto the fake chunk
```

In modern glibc (tcache present) you must first **fill the tcache** for that size so
`free(c)` reaches the unsorted-bin/consolidation path instead of tcache. Result: a later
malloc returns a pointer into the fake-chunk region (e.g. onto the stack), giving arbitrary
write.

!!! warning
    `prev_size` must exactly equal the offset from `c` back to the fake chunk; modern glibc
    also generally requires a heap leak to compute it.

## Mitigation

glibc's `unlink` enforces `chunksize(P) != prev_size(next_chunk(P))` (the corruption-of-size
check). Later glibc adds the `prev_size`-vs-`size` consistency check and tcache count/key
checks, raising requirements. See `off-by-null-poison-null-byte` and `unsafe-unlink`.

## References

- [how2heap/glibc_2.35/house_of_einherjar.c — shellphish/how2heap](https://github.com/shellphish/how2heap/blob/master/glibc_2.35/house_of_einherjar.c)
- [House of Einherjar — CTF Wiki EN](https://ctf-wiki.mahaloz.re/pwn/linux/glibc-heap/house_of_einherjar/)
