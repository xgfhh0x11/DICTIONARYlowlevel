# House of Pig

> A `calloc`-only exploitation chain for glibc 2.31+: a large-bin attack arms a tcache-stashing-unlink primitive to write near `__free_hook`, a second large-bin attack redirects `_IO_list_all`, and `_IO_str_overflow`'s internal `malloc`/`memcpy`/`free` drives FSOP to code execution.

## Mechanism

!!! note "Invariant abused"
    `calloc` deliberately **skips the tcache**, so techniques that rely on tcache poisoning of the returned pointer do not work against a `calloc`-only allocator. House of Pig sidesteps this by never needing `calloc` to hand back a poisoned chunk. Instead it leans on `_IO_str_overflow`, an IO routine that internally performs `malloc` → `memcpy` → `free`. Because that `free` *does* interact with tcache, an attacker who has pre-seeded the tcache linked list (via a **tcache-stashing-unlink attack**, itself armed by a **large-bin attack** that plants a controlled pointer near `__free_hook`) can convert the IO machinery's allocation into a write to `__free_hook`. A second large-bin attack overwrites `_IO_list_all` so the forged `_IO_FILE` is reached during the IO flush. The whole chain therefore composes three otherwise-modest primitives into FSOP code execution without ever depending on `malloc`/`calloc` returning attacker memory directly.

## Walkthrough

Applies to **glibc 2.31 and later**. Requires a UAF with read/write over freed chunks and a reachable IO flush (`exit`, abort, or `main` return).

1. **Large-bin attack #1 — plant near `__free_hook`.** Use the UAF to corrupt a large-bin chunk's `bk_nextsize` (and `fd`/`bk`) so the large-bin insertion writes a controlled heap address to `__free_hook - 0x8`. This sets up the tcache list head target.

   ```text
   largebin insert -> *(__free_hook - 0x8) = heap_ptr
   ```

2. **Tcache-stashing-unlink attack — head the list at `__free_hook`.** Drive a tcache count/stash so that the stashing-unlink path places `__free_hook - 0x10` at the head of a tcache bin. Now the *next* tcache allocation of that size will return `__free_hook - 0x10`, letting a later free/copy land on `__free_hook`.

3. **Large-bin attack #2 — hijack `_IO_list_all`.** A second large-bin attack writes a heap address into `_IO_list_all`, so during the IO flush glibc treats that heap address as a `FILE`.

   ```text
   largebin insert -> _IO_list_all = &fake_file (heap)
   ```

4. **Forge the `_IO_str` FILE.** Build the fake `_IO_FILE` so the flush reaches `_IO_str_overflow`. That routine computes a new buffer size, calls `malloc`/the allocator, `memcpy`s the old buffer in, then `free`s the old buffer. With the tcache head pointed at `__free_hook - 0x10`, the allocation/free sequence writes the attacker's value (e.g. `system`) at `__free_hook`, and the `free(ptr)` it performs invokes it with a controlled argument.

5. **Trigger.** Cause the IO flush (`exit`/abort/return). `_IO_flush_all_lockp` walks `_IO_list_all`, dispatches the forged str-file, `_IO_str_overflow` runs, `__free_hook` is set, and the subsequent free executes `system("/bin/sh")`.

!!! warning "Footguns"
    - The two large-bin attacks each consume a precisely-sized chunk and require correct `fd_nextsize`/`bk_nextsize` corruption; ordering of inserts matters.
    - The `_IO_str_overflow` size arithmetic must produce a buffer size whose freed old chunk falls into the tcache bin you primed — get the size class wrong and the stashing-unlink head is never consumed.
    - `__free_hook` exists only up to glibc 2.33; on 2.34+ the hook is removed, so the final write target must change (e.g. an FSOP-to-`system` path or another function pointer).

## Detection

- Large-bin chunks whose `*_nextsize` pointers reference `__free_hook`/`_IO_list_all` neighborhoods.
- `_IO_list_all` pointing into the heap.
- A tcache bin whose head points just below `__free_hook`.

## Mitigation

- **glibc 2.34**: removal of `__malloc_hook`/`__free_hook` breaks the final write target, forcing a redesigned tail.
- Large-bin insertion integrity checks (`bk_nextsize`/`fd_nextsize` validation) added in later glibc reduce the large-bin-attack reliability.
- Safe-linking (2.32+) and tcache count sanity checks raise the cost of the stashing-unlink stage.

## References

- [House of Pig — CTF Wiki](https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/house-of-pig/)
- [Linux Advanced Heap Exploitation — House of Pig (full PoC) — ContentSombre](https://medium.com/@ContentSombre/linux-advanced-heap-exploitation-house-of-pig-full-poc-500a40763f63)
- [Overview of GLIBC heap exploitation techniques — 0x434b](https://0x434b.dev/overview-of-glibc-heap-exploitation-techniques/)
