# io_uring reference-counting UAF (CVE-2021-20226)

> An early io_uring bug shares the caller's `files_struct` with worker threads without taking a reference, so a concurrent `close()` frees a `struct file` still in use — a use-after-free leading to local privilege escalation.

## Mechanism

io_uring offloads work to kernel worker threads. When a request needs the submitter's open-file table, `io_grab_files()` records a pointer to it in the request.

!!! note
    In the vulnerable code `io_grab_files()` did `req->work.files = current->files;` with **no** reference-count increment on the `files_struct`. The bug couples with an `fdget()` fast path: when `files_struct->count == 1`, `fdget()` skips incrementing the per-`file` refcount, assuming single-threaded safety. But a worker thread can now use that file table while the owning task concurrently calls `close()`/`IORING_OP_CLOSE`, freeing the `struct file` out from under the in-flight operation — a use-after-free.

!!! warning
    The freed object is a `struct file` (filp cache); reusing the slot before the dangling worker access yields kernel memory corruption and, ultimately, privilege escalation.

## Walkthrough

From the Flatt Security / ZDI analysis (Ryota Shiga, ZDI-2021-001):

1. Submit io_uring work that causes a worker to hold `current->files` via `io_grab_files()` without a reference.
2. Keep `files_struct.count == 1` so the `fdget()` optimization avoids per-file refcounting.
3. Have the worker run a `close()`-like operation (`IORING_OP_CLOSE`) so the `struct file` is freed while still referenced through the un-refcounted path.
4. Reclaim the freed `filp` slot with a controlled object and act on the dangling reference.

Vulnerable code in `fs/io_uring.c` (kernel 5.6.19); affected from ~5.5/5.6 (when file ops like open/close were added to io_uring) through 5.7. Fixed by commit `0f2122045b946241a9e549c2a76cea54fa58a7ff`, which takes a proper reference to `files_struct` during the worker handoff.

## Detection

KASAN reports a use-after-free on a `struct file` triggered from an io_uring worker around `IORING_OP_CLOSE`. The version range is the reliable indicator.

## Mitigation

Update to a fixed kernel (≥ 5.10.2 stable backports / the fixing commit). Disabling unprivileged io_uring removes the path; later kernels redesigned io_uring's file-table handling.

## References

- [CVE-2021-20226: a reference counting bug which leads to LPE in io_uring (GMO Flatt Security)](https://flatt.tech/research/posts/a-reference-counting-bug-which-leads-to-local-privilege-escalation-in-io-uring/)
- [CVE-2021-20226: A Reference-Counting Bug in the Linux Kernel io_uring Subsystem (Zero Day Initiative)](https://www.zerodayinitiative.com/blog/2021/4/22/cve-2021-20226-a-reference-counting-bug-in-the-linux-kernel-iouring-subsystem)
- [oss-security — CVE-2021-20226 use-after-free in io_uring](https://www.openwall.com/lists/oss-security/2021/02/05/7)
