# Arbitrary read via msg_msg

> Corrupt the `m_ts` size field of a System V `struct msg_msg` so `msgrcv(..., MSG_COPY)` copies past the original allocation, yielding a relative out-of-bounds kernel read.

## Mechanism

!!! note
    `msgsnd()` allocates one kmalloc chunk holding a `struct msg_msg` header followed
    **inline** by the message payload. The header field `m_ts` records the text size. If an
    attacker corrupts `m_ts` to a value larger than the real payload (via an adjacent
    overflow or a UAF write into the header), a later read transfers `m_ts` bytes, reading
    past the allocation. `MSG_COPY` is the enabling trick: `do_msgrcv()` with `MSG_COPY`
    copies the message via `memcpy` while **leaving it in the queue** (non-destructive) and
    bypassing hardened-usercopy validation, so the inflated message can be read repeatedly.

The header layout:

```c
struct msg_msg {
    struct list_head m_list;    /* also leaks heap pointers if read */
    long m_type;
    size_t m_ts;                /* message text size  <-- corrupt this */
    struct msg_msgseg *next;
    void *security;
    /* message payload follows immediately */
};                              /* 0x30 bytes */

struct msg_msgseg {
    struct msg_msgseg *next;
    /* inline data follows */
};                              /* 0x8-byte header */
```

`DATALEN_MSG = PAGE_SIZE - sizeof(struct msg_msg)` = `0xfd0`;
`DATALEN_SEG = PAGE_SIZE - sizeof(struct msg_msgseg)` = `0xff8`.

## Walkthrough

```c
int qid = msgget(IPC_PRIVATE, 0644 | IPC_CREAT);

struct { long mtype; char mtext[SZ]; } m = { .mtype = 1 };
msgsnd(qid, &m, SZ, 0);                 /* allocates msg_msg + payload */

/* ... overflow/UAF raises m_ts to a larger value (and sets next as needed) ... */

struct { long mtype; char buf[BIG]; } out;
msgrcv(qid, &out, BIG, 0, MSG_COPY | IPC_NOWAIT);   /* OOB read of m_ts bytes */
```

!!! warning
    When the inflated `m_ts` makes the copy cross into a would-be segment, the qword that
    `copy_msg()` reads as `next` must be NULL — "the next segment has to start with a null
    qword to avoid kernel panics." Craft the layout so the traversed `next` pointer is NULL
    or a controlled valid `msg_msgseg`.

## Detection

`MSG_COPY` requires `CONFIG_CHECKPOINT_RESTORE`; monitoring for `msgrcv` with `MSG_COPY`
from unprivileged processes flags this read variant.

## Mitigation

- Disabling `CONFIG_CHECKPOINT_RESTORE` removes the `MSG_COPY` non-destructive read path.
- The copy goes through `memcpy`, so hardened-usercopy does **not** stop it — defense
  relies on preventing the initial `m_ts` corruption (allocator hardening, cache
  isolation).

## References

- [corCTF 2021 Fire of Salvation: msg_msg arbitrary read/write (Will's Root)](https://www.willsroot.io/2021/08/corctf-2021-fire-of-salvation-writeup.html)
- [corCTF 2021 Wall Of Perdition: msg_msg arbitrary read/write (syst3mfailure)](https://syst3mfailure.io/wall-of-perdition/)
