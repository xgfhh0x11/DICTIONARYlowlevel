# musl mallocng Fake Meta Construction

> Forge a `struct meta` (in a page whose `meta_area.check` equals the leaked `ctx.secret`) to drive a controlled free/alloc path.

## Mechanism

!!! note "The invariant being broken"
    mallocng's out-of-band `struct meta` and its enclosing `struct meta_area`:

    ```c
    struct meta {
        struct meta *prev, *next;
        struct group *mem;
        volatile int avail_mask, freed_mask;
        uintptr_t last_idx:5;
        uintptr_t freeable:1;
        uintptr_t sizeclass:6;
        uintptr_t maplen:8*sizeof(uintptr_t)-12;
    };
    struct meta_area { uint64_t check; struct meta_area *next; int nslots; struct meta slots[]; };
    ```

    `get_meta()` derives the `meta_area` by page-aligning the meta pointer
    (`area = (void*)((uintptr_t)meta & -4096)`) and asserts
    `area->check == ctx.secret`. A forged meta must therefore live in a page whose
    first 8 bytes equal the leaked secret — that secret is the single gate the whole
    chain must pass.

## Walkthrough

High-level, from the musl source and the mooosl write-up:

1. **Leak `ctx.secret`.**
2. Pick a writable page; place a fake `struct meta_area` at its 4 KB-aligned start with
   `check = secret`.
3. Inside that page, craft a fake `struct meta` with `mem` -> fake group (see
   `musl-mallocng-fake-group-construction`), `prev`/`next` set for the intended unlink
   target (see `musl-mallocng-meta-unlink-attack`), and
   `avail_mask`/`freed_mask`/`last_idx`/`sizeclass` chosen so the relevant asserts pass
   and the allocator believes a slot is free-able.
4. Drive a `free()` (or alloc) through the forged group->meta to reach the desired sink —
   either an arbitrary-malloc primitive or the meta-unlink write.

## Detection

- Verify meta pointers fall within real `meta_area` allocations; fuzz with assertions
  enabled.
- Monitor for `meta_area->check` reads against attacker-writable pages.

## Mitigation

- Strongly protect / rotate `ctx.secret`.
- Keep meta_areas in dedicated, guard-page-isolated mappings (mallocng allocates meta
  out-of-band specifically to separate it from user data).
- Enable assertions in hardened builds.

## References

- [musl mallocng source — meta.h (struct meta, struct meta_area, get_meta)](https://git.musl-libc.org/cgit/musl/tree/src/malloc/mallocng/meta.h)
- [DEF CON Quals 2021 "mooosl" write-up (cscosu)](https://github.com/cscosu/ctf-writeups/tree/master/2021/def_con_quals/mooosl)
