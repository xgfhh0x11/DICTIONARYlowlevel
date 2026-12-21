# msg_msg arbitrary read/write object

> System V messages (`msgsnd`/`msgrcv`) are elastic kmalloc objects whose inline header — `m_ts` and `next` — controls how far the kernel copies and from/to where, turning a one-shot corruption of a `struct msg_msg` into a relative OOB read or a `next`-pointer-driven arbitrary read/write.

## Mechanism

!!! note
    Each `msgsnd()` allocates **one** kmalloc chunk that begins with a fixed
    `struct msg_msg` header and is followed **inline** by the first slice of message text.
    Two header fields are load-bearing for an attacker:

    - `m_ts` — the message text size. On receive, the kernel copies exactly `m_ts` bytes
      to userland. Inflating `m_ts` past the real payload yields a **relative OOB read**.
    - `next` — a pointer to a `struct msg_msgseg` continuation segment. The kernel
      *trusts* this pointer when a message spans multiple chunks: it copies the
      continuation data **from `next`** (on receive) or **to `next`** (on send, via the
      `copy_from_user` that runs while the chunk is already linked). Overwriting `next`
      with an attacker-chosen kernel address therefore gives **arbitrary read** (msgrcv)
      or, with a userfaultfd stall mid-copy, **arbitrary write** (msgsnd).

    The invariant being violated is that `m_ts` and `next` are *supposed* to describe the
    object's own allocation. They are normal heap data, so any adjacent overflow, UAF
    write, or cross-cache reclaim that touches the header lets the attacker redefine the
    object's geometry after allocation — the definition of an **elastic object**.

Header layout (from `ipc/msgutil.c` / the corCTF 2021 writeups):

```c
struct msg_msg {
    struct list_head m_list;    /* 0x00: queue links; also leaks heap ptrs if read */
    long  m_type;               /* 0x10: message type (mtype) */
    size_t m_ts;                /* 0x18: text size  <-- inflate for OOB read */
    struct msg_msgseg *next;    /* 0x20: continuation segment <-- hijack for arb r/w */
    void *security;             /* 0x28: LSM blob, usually NULL */
    /* message payload follows immediately */
};                              /* sizeof == 0x30 */

struct msg_msgseg {
    struct msg_msgseg *next;    /* 0x00: next continuation */
    /* inline data follows */
};                              /* header == 0x8 */
```

`DATALEN_MSG = PAGE_SIZE - sizeof(struct msg_msg) = 0xfd0`;
`DATALEN_SEG = PAGE_SIZE - sizeof(struct msg_msgseg) = 0xff8`. A message larger than
`DATALEN_MSG` is split by `load_msg()`/`alloc_msg()` into a header chunk plus a singly
linked chain of `msg_msgseg` chunks (default `msgmax` 8192 ⇒ at most a few segments).

## Walkthrough

The message is a controllable-size kmalloc allocation: pick the payload length so the
chunk lands in your target slab cache (e.g. `kmalloc-cg-1k`, `kmalloc-4k`), spray many to
groom the freelist, then corrupt one header.

```c
#include <sys/ipc.h>
#include <sys/msg.h>

#define DATALEN_MSG 0xfd0

/* size = total user bytes; header chunk holds min(size, DATALEN_MSG) inline */
struct msgbuf_big { long mtype; char mtext[0x2000]; };

int qid = msgget(IPC_PRIVATE, 0644 | IPC_CREAT);

struct msgbuf_big m = { .mtype = 1 };
memset(m.mtext, 'A', sizeof(m.mtext));
/* sending 0x1fc8 bytes -> one header chunk (0xfd0 inline) + one msg_msgseg chunk */
msgsnd(qid, &m, 0x1fc8, 0);
```

**(a) Relative OOB read — inflate `m_ts`.** After a UAF/overflow raises `m_ts` to a value
larger than the real payload, read it back **non-destructively** with `MSG_COPY`:

```c
struct msgbuf_big out;
/* MSG_COPY (needs CONFIG_CHECKPOINT_RESTORE) copies via memcpy and leaves the
   message in the queue, so the inflated read can be repeated */
ssize_t n = msgrcv(qid, &out, sizeof(out.mtext), 0, MSG_COPY | IPC_NOWAIT);
/* out.mtext now contains m_ts bytes, spilling past the original chunk */
```

!!! warning
    `MSG_COPY` (`do_msgrcv`) uses `copy_msg()` which `memcpy`s segment by segment. When the
    inflated read reaches the point where the kernel expects a continuation, it dereferences
    the chunk's `next` qword. If that qword is non-NULL garbage the kernel faults. The
    canonical rule from the writeups: **"the next segment has to start with a null qword to
    avoid kernel panics."** Groom the adjacent object so the traversed `next` is NULL or a
    valid `msg_msgseg`.

**(b) Arbitrary read — hijack `next`.** Free a header chunk via the message queue (corrupt
`m_list.next/prev` so unlink frees a chosen address), reallocate it, and overwrite `next`
to point at the target kernel address. A subsequent `msgrcv()` copies the continuation
data **from** the target into userland. The target must begin with a NULL qword (its own
`next`) so the chain terminates cleanly.

**(c) Arbitrary write — `next` + userfaultfd.** During `msgsnd()` of a multi-segment
message, `load_msg()` does a `copy_from_user` into each segment **after** the header chunk
is allocated. Place the segment payload on a userfaultfd-registered page so the copy stalls
mid-`msgsnd`; while stalled, corrupt `next` to the target; release the fault and the
`copy_from_user` writes attacker bytes **to** the target address.

```text
expected end-to-end primitive:
  spray msg_msg in target cache ──▶ corrupt one header (overflow / UAF / cross-cache)
    ├─ inflate m_ts  ─▶ MSG_COPY ─▶ relative OOB read (leak heap/kbase, find creds)
    └─ hijack next   ─▶ msgrcv    ─▶ arbitrary read of cred struct
                     └─ msgsnd+uffd ─▶ arbitrary write (overwrite creds uid/gid ⇒ root)
```

This is the read/write engine behind CVE-2021-22555 (Netfilter `xt_compat` OOB) and the
corCTF 2021 "Fire of Salvation" / "Wall of Perdition" challenges; see the related note on
[relative OOB read via msg_msg](arbitrary-read-via-msg-msg.md) for the `m_ts`-only variant.

## Detection

- `MSG_COPY` reads require `CONFIG_CHECKPOINT_RESTORE`; unprivileged `msgrcv(..., MSG_COPY)`
  is rare and flaggable.
- Bursts of `msgget`/`msgsnd` allocating many identically sized messages (heap spray
  signature). Per-namespace `msgmni`/`msgmax` accounting limits and audits the volume.

## Mitigation

- `copy_msg()` uses `memcpy`, so hardened-usercopy does **not** stop the inflated copy —
  defense rests on preventing the initial header corruption: allocator hardening
  (`CONFIG_SLAB_FREELIST_HARDENED`), cache isolation / `CONFIG_KMALLOC_SPLIT_VARSIZE`,
  and per-cgroup `kmalloc-cg-*` separation that keeps `msg_msg` away from victim objects.
- Disabling `CONFIG_CHECKPOINT_RESTORE` removes the non-destructive `MSG_COPY` read path.
- Constraining `msgmax`/`msgmni` shrinks the spray surface.

## References

- [corCTF 2021 Fire of Salvation: msg_msg arbitrary read/write (Will's Root)](https://www.willsroot.io/2021/08/corctf-2021-fire-of-salvation-writeup.html)
- [corCTF 2021 Wall Of Perdition: msg_msg arbitrary read/write (syst3mfailure)](https://syst3mfailure.io/wall-of-perdition/)
