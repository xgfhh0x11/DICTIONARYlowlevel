# io_uring loop_rw_iter type confusion / incorrect free (CVE-2021-41073)

> When io_uring uses *provided buffers*, `req->rw.addr` holds a kernel pointer to an `io_buffer`; `loop_rw_iter()` advances that pointer unconditionally, so the request later `kfree()`s the wrong kernel object — a controllable free that becomes a use-after-free LPE.

## Mechanism

io_uring read/write requests normally treat `req->rw.addr` as a userland buffer address. The `IORING_OP_PROVIDE_BUFFERS` opcode lets a program pre-register buffers; when such a request consumes a provided buffer, `req->rw.addr` is repurposed to point at the *kernel-side* `struct io_buffer` that manages the buffer. On completion, `io_put_rw_kbuf()` reads that pointer back and `io_put_kbuf()` calls `kfree()` on it.

!!! note
    The invariant broken here is **type symmetry between setup and advance**. `loop_rw_iter()` is the fallback that loops a synchronous read/write when the underlying file lacks an iterator op. When it sets up the *next* segment it correctly branches on the iter type (bvec vs iovec). But when it *advances* by the number of bytes processed it did not branch: it unconditionally did `req->rw.addr += nr;`. For the provided-buffers (bvec) case `req->rw.addr` is the kernel `io_buffer` pointer — so the advance silently corrupts a kernel pointer by an attacker-influenced offset `nr`. When `io_put_kbuf()` later runs `kfree((struct io_buffer *)req->rw.addr)`, it frees the wrong slab object at a controllable distance from the real one.

!!! warning
    `io_buffer` lives in `kmalloc-32` (it is 32 bytes). Freeing the wrong `kmalloc-32` object hands the attacker a use-after-free / arbitrary-free primitive in that cache, which is then groomed into a full local privilege escalation.

## Walkthrough

From Jens Axboe's fix and the public PoCs (chompie1337, QiuhaoLi):

1. Register provided buffers with `IORING_OP_PROVIDE_BUFFERS` so future read/writes draw from them and set `req->rw.addr` to an `io_buffer` kernel pointer.
2. Issue a read/write against a file that falls into the `loop_rw_iter()` slow path with a partial transfer, so `nr` is non-zero and `req->rw.addr += nr` shifts the kernel pointer.
3. Completion runs `io_put_rw_kbuf()` → `io_put_kbuf()` → `kfree()` on the corrupted pointer, freeing an adjacent `kmalloc-32` object.
4. Reclaim the freed slot with a controlled object; combine with `/proc/<pid>/maps` infoleaks to defeat KASLR and build read/write for LPE.

??? example "Affected versions and fix"
    Vulnerable: `loop_rw_iter()` in `fs/io_uring.c`, Linux 5.10 through 5.14.6. Fixed by commit `16c8d2df7ec0eed31b7d3b61cb13206a7fb930cc` ("io_uring: ensure symmetry in handling iter types in loop_rw_iter()"), which only adjusts `req->rw.addr`/`req->rw.len` for the bvec case and only calls `iov_iter_advance()` for the non-bvec case, restoring setup/advance symmetry.

## Detection

KASAN flags an invalid/double free or UAF in `kmalloc-32` originating from `io_put_kbuf()`/`io_put_rw_kbuf()` after an io_uring read/write that used provided buffers. The 5.10–5.14.6 range with `IORING_OP_PROVIDE_BUFFERS` usage is the indicator.

## Mitigation

Update past 5.14.6 / apply commit `16c8d2df7ec0`. Restrict io_uring (`kernel.io_uring_disabled`, or seccomp-deny `io_uring_setup`) where it is not required.

## References

- [io_uring — new code, new bugs, and a new exploit technique (STAR Labs)](https://starlabs.sg/blog/2022/06-io_uring-new-code-new-bugs-and-a-new-exploit-technique/)
- [CVE-2021-41073 Detail (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2021-41073)
- [Linux_LPE_io_uring_CVE-2021-41073 (chompie1337)](https://github.com/chompie1337/Linux_LPE_io_uring_CVE-2021-41073)
- [io_uring: ensure symmetry in handling iter types in loop_rw_iter() (lkml)](https://lkml.iu.edu/hypermail/linux/kernel/2109.2/06355.html)
