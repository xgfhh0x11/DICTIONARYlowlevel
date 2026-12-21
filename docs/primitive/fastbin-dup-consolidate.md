# fastbin dup consolidate

> Trigger malloc_consolidate to clear the fastbin head and bypass the double-free check.

## Mechanism

Instead of freeing a second chunk to dodge the `fasttop` head check, you trigger
**`malloc_consolidate`** by requesting a large (`>= 0x400`) chunk. `malloc_consolidate`
flushes the fastbins into the unsorted bin / merges with top, which **clears the
fastbin head**. The chunk you already freed into the fastbin is therefore no longer
the head, so freeing it a second time passes the check — and it ends up allocatable
twice.

!!! note
    This is a variant of `fastbin-dup` that needs only one freeable chunk plus one
    large allocation, rather than a second same-size chunk to swap the head.

## Walkthrough

```c
void *p1 = malloc(0x40);
free(p1);                 // p1 -> fastbin (head)

void *p2 = malloc(0x400); // large request triggers malloc_consolidate,
                          // draining the fastbin so p1 is no longer "head"
free(p1);                 // ACCEPTED: fasttop double-free check bypassed

void *p3 = malloc(0x40);  // p3 == p1
```

**Expected output:** `p3` (and a subsequent same-size malloc) alias `p1` — the same
address handed out twice, proving the consolidate path bypassed the `fasttop` check.

## Mitigation

Same surface as `fastbin-dup`: the `fasttop` head check is the thing being bypassed.
glibc tcache key (2.29+) and safe-linking (2.32+) constrain the follow-on
exploitation but not the consolidate trick itself.

## References

- [fastbin_dup_consolidate.c (glibc_2.35)](https://raw.githubusercontent.com/shellphish/how2heap/master/glibc_2.35/fastbin_dup_consolidate.c)
- [CTF-Wiki: fastbin attack](https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/fastbin-attack/)
