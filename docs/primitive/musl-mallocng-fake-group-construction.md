# musl mallocng Fake Group Construction

> Lay a forged `struct group` at an attacker-resolved base so `get_meta()` follows it into a controlled meta, yielding an arbitrary-malloc primitive.

## Mechanism

!!! note "The invariant being broken"
    mallocng's `struct group` sits at the base computed from the in-band offset
    (`p - UNIT*offset - UNIT`):

    ```c
    struct group {
        struct meta *meta;
        unsigned char active_idx:5;
        char pad[UNIT - sizeof(struct meta *) - 1];
        unsigned char storage[];
    };
    ```

    Its first field is a pointer to the out-of-band `struct meta`; `active_idx` bounds
    the active slots. Because `get_meta()` follows `base->meta` and then asserts
    `meta->mem == base`, controlling the offset (see `musl-mallocng-cycling-offset`)
    plus the bytes at the computed base lets an attacker present a **fully forged
    group**.

## Walkthrough

High-level, from the musl source and the mooosl write-up. Requires a leak of
`ctx.secret` plus control over a region of writable memory:

1. Write the desired in-band offset so `get_meta()` computes a base inside
   attacker-controlled memory.
2. Lay a fake `struct group` there whose `meta` field points to a fake `struct meta`
   (see `musl-mallocng-fake-meta-construction`).
3. Ensure the fake meta's `mem` points back at the fake group so
   `assert(meta->mem == base)` passes.
4. Satisfy remaining `get_meta()` checks (index `<= last_idx`, slot not in
   `avail_mask`/`freed_mask`, `area->check == ctx.secret`). Freeing/allocating through
   the forged group is what yields the arbitrary-malloc / controlled-pointer primitive.

## Detection

- Validate that group bases land inside known group mmaps; canary / guard pages around
  groups.
- Instrument `get_meta()` asserts in test/fuzz builds; alert on `malloc()` returning
  pointers outside any tracked arena.

## Mitigation

- Protect `ctx.secret` — its leak is the linchpin; without it the `area->check` assert
  fails.
- Enable assertions; ASLR + guard pages reduce attacker ability to place a fake group at
  a predictable spot.

## References

- [musl mallocng source — meta.h (struct group, get_meta)](https://git.musl-libc.org/cgit/musl/tree/src/malloc/mallocng/meta.h)
- [DEF CON Quals 2021 "mooosl" write-up (cscosu)](https://github.com/cscosu/ctf-writeups/tree/master/2021/def_con_quals/mooosl)
