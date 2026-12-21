# musl mallocng Meta Unlink Attack

> Drive `dequeue()` on a forged `struct meta` with attacker-controlled `prev`/`next` to obtain a write primitive — mallocng has no safe-unlink check.

## Mechanism

!!! note "The invariant being broken"
    When a `struct meta` becomes entirely free it is removed from its doubly-linked
    active list by `dequeue()`:

    ```c
    static inline void dequeue(struct meta **phead, struct meta *m)
    {
        if (m->next != m) {
            m->prev->next = m->next;   // write
            m->next->prev = m->prev;   // write
            if (*phead == m) *phead = m->next;
        } else *phead = 0;
        m->prev = m->next = 0;
    }
    ```

    There is **no** check that `m->next->prev == m && m->prev->next == m`. With
    attacker-controlled `prev`/`next` (forged via the cycling-offset -> fake-group ->
    fake-meta chain), `m->prev->next = m->next` writes `next` into
    `*(prev + offsetof(next))`, and `m->next->prev = m->prev` writes `prev` into
    `*(next + offsetof(prev))` — a (semi-)arbitrary write where both operands must be
    writable.

## Walkthrough

High-level, from the musl source and the mooosl write-up:

1. Build a fake offset -> fake group -> fake meta chain (see
   `musl-mallocng-cycling-offset`, `-fake-group-construction`, `-fake-meta-construction`)
   so `get_meta()` accepts it.
2. Arrange the fake meta to look fully free so the free path calls `dequeue()`.
3. Set `prev`/`next` to encode `target` and `value`.
4. Trigger the free; the unlink lands the write on a chosen writable pointer (e.g. a
   saved pointer / table) to escalate.

## Detection

- Add `m->next->prev == m && m->prev->next == m` consistency checks (the obvious
  safe-unlink hardening); compile asserts in for fuzzing.
- Detect writes to pointer tables correlated with `free()` of a fully-freed group;
  hardened-malloc comparison harnesses.

## Mitigation

- Safe-unlink consistency checks on `dequeue()`; pointer-encoding of list links
  (Safe-Linking style).
- Protect `ctx.secret` — the entire chain depends on passing `area->check`; cookie
  hygiene is the highest-leverage control.
- Guard-page isolation of meta.

## References

- [musl mallocng source — meta.h (dequeue / queue, no fd->bk check)](https://git.musl-libc.org/cgit/musl/tree/src/malloc/mallocng/meta.h)
- [DEF CON Quals 2021 "mooosl" write-up (cscosu)](https://github.com/cscosu/ctf-writeups/tree/master/2021/def_con_quals/mooosl)
- [Pumping Iron on the Musl Heap — CVE-2022-24834 (NCC Group / Fox-IT)](https://www.nccgroup.com/research-blog/pumping-iron-on-the-musl-heap-real-world-cve-2022-24834-exploitation-on-an-alpine-mallocng-heap/)
