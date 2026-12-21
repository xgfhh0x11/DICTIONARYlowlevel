# udmabuf driver page UAF (CVE-2023-2008)

> The udmabuf driver fails to validate the user-supplied offset/size against the source memfd's page array, so faulting an out-of-range index dereferences pages past the end of the array — a use-after-free / physical-page-reuse primitive.

## Mechanism

!!! note
    The udmabuf driver builds a DMA buffer from the pages of a user-supplied `memfd`. The
    vulnerable path (`udmabuf_create`) validates the source memfd via `check_memfd_seals()`,
    which is governed by `#define SEALS_WANTED (F_SEAL_SHRINK)` and
    `#define SEALS_DENIED (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)` — it requires `F_SEAL_SHRINK`
    and forbids the write seals (so the backing pages cannot be shrunk away underneath udmabuf).
    The bug (CVE-2023-2008, fixed in 5.19-rc4) is that the code did **not** properly validate
    the user-supplied `offset`/`size` against the memfd's actual page array: an attacker could
    supply values lying **outside** the memfd `pages[]`. When the udmabuf fault handler later
    faulted such an out-of-range index, it dereferenced/took a reference on "whatever comes next
    in memory" past the end of the array — a use-after-free / reuse of arbitrary physical pages,
    and per the official description a path to privilege escalation and kernel code execution.

## Walkthrough

```c
int fd = memfd_create("buf", MFD_ALLOW_SEALING);
ftruncate(fd, size);                              /* back the memfd with pages */
fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK);            /* satisfy SEALS_WANTED; avoid F_SEAL_WRITE */

int udma = open("/dev/udmabuf", O_RDWR);
struct udmabuf_create cfg = { .memfd = fd, .offset = OOB_OFFSET, .size = OOB_SIZE };
int buf = ioctl(udma, UDMABUF_CREATE, &cfg);      /* offset/size index past pages[] */

void *p = mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_SHARED, buf, 0);
*(volatile char *)p;                              /* fault -> OOB pages[] index -> stale page ref */
```

1. `check_memfd_seals()` passes because `F_SEAL_SHRINK` is present and the denied write seals
   are absent.
2. The chosen `offset`/`size` produce a page index past the end of the udmabuf `pages[]` array.
3. Faulting the mapping makes the handler take a reference to an adjacent/stale page — control
   of a physical page that can be reused elsewhere (UAF / physical-page-reuse primitive).

!!! warning
    The current upstream `udmabuf.c` is the post-fix version (it pins via
    `memfd_pin_folios()` and later took the inode lock around `check_memfd_seals()` for a
    *separate* TOCTOU fix). Pre-fix line-level offsets are best read in the Blue Frost writeup;
    the function name (`udmabuf_create`), seal constants, and "OOB index into pages array → page
    UAF" mechanism are confirmed.

## Detection

Unprivileged use of `/dev/udmabuf` with `UDMABUF_CREATE` offsets/sizes inconsistent with the
backing memfd length is the behavioral signal.

## Mitigation

- Patched in Linux 5.19-rc4 by validating the offset/size against the memfd page array; later
  hardened by holding the inode lock around the seal check.
- Restrict access to `/dev/udmabuf` (it requires the udmabuf misc device to be present and
  accessible).

## References

- [CVE-2023-2008 — Analyzing and exploiting a bug in the udmabuf driver (Blue Frost Security)](https://labs.bluefrostsecurity.de/blog/cve-2023-2008.html)
- [drivers/dma-buf/udmabuf.c (torvalds/linux)](https://github.com/torvalds/linux/blob/master/drivers/dma-buf/udmabuf.c)
