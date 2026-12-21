# Use-after-free

> Dereferencing a pointer to memory that has already been freed; once the allocator reuses that memory for an attacker-controlled object, the stale pointer operates on attacker data.

## Mechanism

`free()` returns a chunk to the allocator but does **not** null the caller's
pointer; that pointer becomes a `dangling-pointer`. The danger materializes when
the freed chunk is reallocated for a different object: the old (dangling) pointer
and the new object now alias the same bytes. Reads through the stale pointer leak
the new object; writes corrupt it. CWE-416 lists three root causes:

!!! note
    UAF arises from (1) **race conditions** — one thread frees while another still
    uses the object; (2) **improper error handling** — an error path frees early,
    then later code uses the pointer; (3) **reference-count confusion** — unclear
    ownership leads to a premature `free`/`put` while other holders remain.
    — CWE-416

The exploitation pattern is "free → reclaim → use": free the victim, spray
objects of the same size class so one lands in the freed slot
(`heap-grooming-feng-shui`), then trigger the stale use. If the victim type has a
function pointer (a C++ vtable, an `ops` table, a callback), the attacker controls
indirect control flow (`vtable-hijacking`, `function-pointer-overwrite`).

## Walkthrough

Minimal CWE-416 shape:

```c
char *p = malloc(0x40);
free(p);                 /* p now dangling -- not set to NULL */
/* ... attacker allocates an object of the same size into the freed slot ... */
char *q = malloc(0x40);  /* very likely returns the same address as p */
strcpy(q, attacker_data);
puts(p);                 /* reads attacker_data through the stale pointer */
```

Control-flow hijack via a reclaimed object with a function pointer:

```c
struct obj { void (*handler)(void); char buf[0x38]; };
struct obj *o = make_obj();
free(o);                       /* dangling */
/* reclaim: spray same-size objects whose first 8 bytes we control */
spray_controlled_8_bytes(target_addr);
o->handler();                  /* calls attacker-chosen address */
```

??? example "AddressSanitizer report"
    ```
    ==9001==ERROR: AddressSanitizer: heap-use-after-free on address 0x...
    READ of size 8 at 0x... thread T0
        #0 0x... in main uaf.c:9
    0x... is located 0 bytes inside of 64-byte region [...]
    freed by thread T0 here:
        #0 free
        #1 0x... in main uaf.c:5
    ```

## Detection

ASan/KASAN report `heap-use-after-free` with allocate/free/use stacks;
quarantine delays reuse to widen the detection window. `MALLOC_CHECK_`, glibc
tcache `key` checks, and Valgrind also flag stale accesses. At scale, syzkaller +
KASAN is the standard kernel UAF finder.

## Mitigation

Null pointers immediately after `free`; use refcounting with disciplined
ownership (`RAII`, `kref`); deploy allocator hardening that delays/randomizes
reuse (quarantine, `GWP-ASan`, kernel `SLAB_TYPESAFE_BY_RCU`); type-segregated
caches (`kmalloc-cg`, dedicated caches) and MTE raise the bar against the
reclaim step.

## References

- [CWE-416: Use After Free](https://cwe.mitre.org/data/definitions/416.html)
