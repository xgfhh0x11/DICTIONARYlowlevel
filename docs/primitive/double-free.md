# Double free

> Freeing the same chunk twice, corrupting the allocator's freelist.

## Mechanism

Calling `free()` twice on the same address corrupts the allocator's freelist so that
two later `malloc()` calls can hand back the **same pointer**, giving overlapping
allocations and a path to write-what-where. The freed chunk appears multiple times
on a bin's list; once it is allocated for object A while still on the list, a later
allocation returns it again for object B, aliasing the two.

!!! note
    CWE-415. In glibc this is the entry point to `tcache-poisoning` and
    `fastbin-dup`: the duplicated chunk's `fd`/`next` pointer can be overwritten to
    redirect the next allocation to an arbitrary address.

## Walkthrough

Generic CWE-415 shape:

```c
char *ptr = malloc(SIZE);
if (abrt) { free(ptr); }
// ...
free(ptr);          // second free on same address -> freelist corruption
```

glibc 2.29+ added a tcache double-free guard. On free, each `tcache_entry` stores a
`key`; if it already equals `tcache`, the allocator scans the bin and aborts:

```c
typedef struct tcache_entry {
  struct tcache_entry *next;
  struct tcache_perthread_struct *key;   /* set on free */
} tcache_entry;

if (__glibc_unlikely (e->key == tcache)) {
  for (tmp = tcache->entries[tc_idx]; tmp; tmp = tmp->next)
    if (tmp == e)
      malloc_printerr ("free(): double free detected in tcache 2");
}
```

This stops a *naive* repeat free. The bypass: any UAF lets you clobber `e->key`
before the second free, and `tcache_get()` performs **no** key check — so tcache
poisoning remains viable (`tcache-key-bypass`). glibc 2.34+ replaced the pointer key
with a `__getrandom()` value to also remove the heap-pointer leak side effect.

??? example "Naive double-free abort"
    ```
    free(): double free detected in tcache 2
    Aborted (core dumped)
    ```

## Detection

ASan/KASAN report "double-free" on the second free; glibc's built-in tcache/fastbin
checks abort with `malloc_printerr`. `glibc` tunables and `MALLOC_CHECK_` add extra
consistency checks.

## Mitigation

Null pointers after free; the glibc tcache `key` and fastbin `fasttop` head checks;
allocator quarantine and randomized keys. All are bypassable given a UAF that
clobbers metadata.

## References

- [CWE-415: Double Free](https://cwe.mitre.org/data/definitions/415.html)
- [ir0nstone: tcache keys](https://ir0nstone.gitbook.io/notes/binexp/heap/tcache-keys)
