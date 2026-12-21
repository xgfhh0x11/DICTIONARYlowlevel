# musl mallocng Cycling Offset

> Rewrite the in-band `offset` field stored below a slot so `get_meta()` resolves an attacker-chosen group base.

## Mechanism

!!! note "The invariant being broken"
    In mallocng (musl >= 1.2.1), each slot carries an in-band **offset** field: a
    `uint16_t` at `p-2` giving the distance (in 16-byte `UNIT`s) from the user pointer
    back to the group base, so `get_meta()` computes `base = p - UNIT*offset - UNIT`.
    To resist deterministic reuse and consume slack, `enframe()` *cycles* the slot's
    starting offset across successive allocations using a per-context counter
    (`ctx.mmap_counter++`, passed to `enframe()` as `ctr`), incrementing in `UNIT`
    steps and wrapping when it exceeds available slack. The offset is **in-band and
    trusted** to point to the controlling group/meta — that trust is the boundary.

## Walkthrough

High-level, from the musl source and the mooosl / NCC-Fox-IT write-ups:

1. A linear overflow / off-by-one reaching the bytes just below a neighbouring chunk's
   user data can rewrite this offset (and the index byte at `p-3`, plus the `p-4`
   flag).
2. The rewritten offset redirects `get_meta()` to compute a **fake group base** of the
   attacker's choosing — the entry point to fake-group / fake-meta construction.
3. `get_meta()` then validates the resulting structures (see
   `musl-mallocng-fake-group-construction`), so a bare offset rewrite must be paired
   with forged group/meta that pass those asserts. Leaking these in-band bytes also
   helps map slot layout.

## Detection

- Guard bytes / canaries straddling the in-band header region.
- musl ships several `get_meta()` checks as `assert()`; compile them in for fuzz/test
  builds.
- Detect `offset` values that resolve a group base outside the expected mmap region.

## Mitigation

- Build musl with assertions enabled in hardened deployments.
- Keep allocations away from attacker-controllable linear overflows; use guard-page
  mappings (mallocng already does this for large groups).
- Treat any adjacency overflow into the in-band header as critical — the in-band design
  is a deliberate space trade-off.

## References

- [DEF CON Quals 2021 "mooosl" write-up (cscosu)](https://github.com/cscosu/ctf-writeups/tree/master/2021/def_con_quals/mooosl)
- [Pumping Iron on the Musl Heap — CVE-2022-24834 (NCC Group / Fox-IT)](https://www.nccgroup.com/research-blog/pumping-iron-on-the-musl-heap-real-world-cve-2022-24834-exploitation-on-an-alpine-mallocng-heap/)
- [musl mallocng source — malloc.c](https://git.musl-libc.org/cgit/musl/tree/src/malloc/mallocng/malloc.c)
