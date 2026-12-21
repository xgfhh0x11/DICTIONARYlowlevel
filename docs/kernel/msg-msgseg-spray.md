# msg_msgseg spray

> A message larger than `DATALEN_MSG` makes `load_msg()` allocate a chain of `struct msg_msgseg` continuation chunks whose entire body is attacker-controlled (only an 8-byte `next` header), giving a near-fully-controlled heap spray in any kmalloc cache from the same `msgsnd()` call.

## Mechanism

!!! note
    The first chunk of a System V message carries the rigid `struct msg_msg` header
    (`0x30` bytes) plus inline text. But when the message text exceeds
    `DATALEN_MSG = 0xfd0`, `load_msg()`/`alloc_msg()` splits the remainder into a singly
    linked list of `struct msg_msgseg` chunks. Each segment has only an **8-byte header**
    (`next`), and the rest of the chunk is raw user data:

    ```c
    struct msg_msgseg {
        struct msg_msgseg *next;   /* 0x00: chain pointer, set by the kernel */
        /* inline data follows — fully attacker-controlled */
    };
    ```

    Because the controllable region of a segment is `chunk_size - 8` and you choose the
    chunk size, `msg_msgseg` is a **higher-fidelity spray object than `msg_msg`**: the
    header chunk has 0x30 bytes of kernel-controlled metadata at the front, but a segment
    only loses the first 8 bytes. This matters for two jobs:

    - **Filling a victim slab with controlled bytes** (e.g. forging a fake object, an
      `iov`, a function pointer table) where you need the controlled data to start as
      early as possible in the chunk.
    - **Reclaiming a freed chunk** in a UAF/cross-cache scenario so the freed slot is
      overwritten with attacker bytes from offset `+8` onward.

    The size of each non-final segment is `DATALEN_SEG = PAGE_SIZE - 8 = 0xff8`; the final
    segment holds the leftover bytes, so by choosing the total message length you place a
    chunk of any size into the matching `kmalloc-*` cache.

`DATALEN_MSG = 0xfd0`, `DATALEN_SEG = 0xff8`. Example split (from the syst3mfailure
writeup): a `0x1fc8`-byte user message becomes one header chunk (`0x30` header + `0xfd0`
inline = page) **plus** one `msg_msgseg` chunk (`0x8` header + `0xff8` inline = page),
both landing in `kmalloc-4k`.

## Walkthrough

To spray a specific cache, size each message so its *segment* matches the target. For a
`kmalloc-512` segment you want a final segment of `~0x200` bytes following a full header
chunk:

```c
#include <sys/ipc.h>
#include <sys/msg.h>
#include <string.h>

#define DATALEN_MSG 0xfd0      /* header-chunk inline capacity */

struct msgbuf { long mtype; char mtext[0x2000]; };

/* allocate one header chunk + one segment of (size - DATALEN_MSG) bytes of payload */
int spray_seg(int qid, size_t seg_bytes, char fill) {
    struct msgbuf m = { .mtype = 1 };
    size_t total = DATALEN_MSG + seg_bytes;        /* > DATALEN_MSG forces a segment */
    memset(m.mtext, fill, total);
    /* the segment body (everything after the kernel-written 8-byte next) is == fill */
    return msgsnd(qid, &m, total, 0);
}

int qid = msgget(IPC_PRIVATE, 0644 | IPC_CREAT);

/* spray N segment chunks into the target cache to groom / reclaim */
for (int i = 0; i < 256; i++)
    spray_seg(qid, 0x1f8, 0x41);   /* 0x8 + 0x1f8 = 0x200 -> kmalloc-512 */
```

After grooming you can read the segment bodies back to inspect what reclaimed them, since
`msgrcv` walks the chain via `next`:

```c
struct msgbuf out;
ssize_t n = msgrcv(qid, &out, sizeof(out.mtext), 0, MSG_COPY | IPC_NOWAIT);
/* out.mtext = header inline data || segment data; offset DATALEN_MSG is segment start */
```

!!! warning
    The kernel writes the 8-byte `next` of every non-final segment, so the **first qword of
    each reclaimed chunk is not yours** — your controlled data starts at `+8`. When using a
    segment to overwrite a freed victim, ensure the victim's first 8 bytes either don't
    matter or that you instead target the body. Conversely, when corrupting a `msg_msg`
    header's `next` to chain into a fake segment, the fake segment's first qword is read as
    *its* `next` and must be NULL (or a valid continuation) to terminate the chain without a
    panic — same NULL-qword invariant as the read/write object variant.

!!! note
    `msg_msgseg` chunks live in the **same caches** as `msg_msg` header chunks; combined,
    a single multi-segment `msgsnd` deposits one `0x30`-headed chunk and one or more
    `0x8`-headed chunks. Mixing the two lets you place both a corruptible header object and
    a high-control filler in one syscall.

See [msg_msg arbitrary read/write object](msg-msg-arbitrary-read-write-object.md) for how a
hijacked `next` turns these segments into arbitrary read/write, and
[slab grooming](slab-grooming.md) / [kmalloc cache feng shui](kmalloc-cache-feng-shui.md)
for placement.

## Detection

- Repeated `msgsnd` of messages larger than `DATALEN_MSG` (0xfd0) from one process is the
  segment-spray fingerprint; non-final segments imply multi-page messages.
- `msgrcv(..., MSG_COPY)` for non-destructive read-back requires `CONFIG_CHECKPOINT_RESTORE`.

## Mitigation

- Per-cgroup `kmalloc-cg-*` caches separate accounted IPC allocations from victim objects,
  blunting reclaim-based sprays.
- `CONFIG_SLAB_FREELIST_HARDENED` / `RANDOM` raise the cost of freelist grooming.
- Tightening `msgmax`/`msgmni` per IPC namespace limits both segment count and spray volume.

## References

- [corCTF 2021 Wall Of Perdition: msg_msg/msg_msgseg arbitrary read/write (syst3mfailure)](https://syst3mfailure.io/wall-of-perdition/)
- [corCTF 2021 Fire of Salvation: msg_msg arbitrary read/write (Will's Root)](https://www.willsroot.io/2021/08/corctf-2021-fire-of-salvation-writeup.html)
