# Unaligned msg_msg technique

> Corrupt the `m_ts` size field or `next` segment pointer of a System V `msg_msg` object — often with just a small/partial overwrite — to turn it into an out-of-bounds read or, with userfaultfd, an arbitrary read/write across the slab.

## Mechanism

!!! note
    `msgsnd()` builds a `struct msg_msg` header (and chained `msg_msgseg` segments for large
    messages) via `load_msg` → `alloc_msg`, copying user data with `copy_from_user()`.
    `msgrcv()` copies `min(bufsz, msg->m_ts)` bytes back via `copy_msg`/`store_msg`, then
    (without `MSG_COPY`) unlinks, `free_msg()`s the object, and walks the `next` segment chain.
    Two primitives follow. **OOB read via `m_ts`:** overwriting the `m_ts` size field (a UAF
    write, or a small/partial overflow into the header) inflates the reported length so
    `msgrcv` copies past the chunk boundary, leaking adjacent slab data and kernel pointers.
    **Arb read/write via `next`:** overwriting the `next` pointer makes the kernel treat an
    attacker-chosen address as a `msg_msgseg`, so a later `msgrcv` copies that target out
    (arbitrary read) or a re-send writes into it (arbitrary write). The "unaligned/partial"
    aspect is that a single null byte or a few low bytes of `m_ts`/`next` is enough to start the
    chain — no full pointer overwrite is required.

## Walkthrough

Confirmed layout (header is `0x30` bytes; `DATALEN_MSG = PAGE_SIZE - sizeof(struct msg_msg)` =
`0xfd0`, `DATALEN_SEG = PAGE_SIZE - sizeof(struct msg_msgseg)` = `0xff8`):

```c
struct msg_msg {
    struct list_head   m_list;    /* prev/next queue linkage */
    long               m_type;
    size_t             m_ts;      /* message text size */
    struct msg_msgseg *next;      /* pointer to next segment */
    void              *security;  /* LSM pointer (NULL without SELinux) */
    /* data follows */
};
```

1. **OOB read (`m_ts`):** spray `msg_msg` so one lands in the freed/UAF chunk; corrupt its
   `m_ts` to a large value; then
   `msgrcv(qid, buf, large, type, IPC_NOWAIT | MSG_NOERROR)` copies past the real bounds,
   leaking adjacent slab/kernel pointers. Use `MSG_COPY` to read *without* unlinking/freeing,
   so the same message can be re-read.
2. **Constraint:** for the `next`-pointer arbitrary read, the target must begin with a NULL
   qword (the chain terminator), or the kernel panics.
3. **Arbitrary write (`next` + userfaultfd):** register a userfaultfd region as the source/dest
   of the `copy_from_user()` in `load_msg()`; trigger a `msgsnd`/`msgrcv` whose copy faults,
   suspending the kernel thread *before* it reads `next`. While stalled, use the UAF to point
   `next` at the target (e.g. `cred - 0x8`); release via `UFFDIO_COPY`; the resumed operation
   writes attacker bytes (e.g. zeros over `cred` uid/gid → root).

!!! warning
    A non-NULL `security` pointer (SELinux/LSM enabled) changes the layout and can break naive
    `m_ts`/`next` math. Target offsets (e.g. `task_struct.cred`) are kernel/config-specific.

## Mitigation

- `CONFIG_SLAB_FREELIST_HARDENED` / `CONFIG_SLAB_FREELIST_RANDOM` complicate the LIFO
  free/realloc swap the technique relies on.
- `CONFIG_HARDENED_USERCOPY` can catch oversized `m_ts` copies that cross object boundaries.
- `vm.unprivileged_userfaultfd = 0` removes the unprivileged stall primitive central to the
  arbitrary-write step.

## References

- [corCTF 2021 Wall Of Perdition — msg_msg arbitrary R/W (syst3mfailure)](https://syst3mfailure.io/wall-of-perdition/)
- [corCTF 2021 Fire of Salvation Writeup — msg_msg arbitrary R/W (Will's Root)](https://www.willsroot.io/2021/08/corctf-2021-fire-of-salvation-writeup.html)
