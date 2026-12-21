# io_uring reference counting bug (CVE-2021-20226)

> An early io_uring shares the caller's `files_struct` with a worker thread without taking a reference, so the `fdget()` single-threaded fast path skips the per-`file` refcount and a concurrent `IORING_OP_CLOSE` frees a `struct file` still in use — a refcount-underflow use-after-free leading to LPE.

## Mechanism

When io_uring offloads work to a kernel worker, the worker needs the submitter's open-file table. `io_grab_files()` records it on the request. The bug is that it shared the table without accounting for the extra user.

!!! note
    Two reference-count invariants combine here. (1) `io_grab_files()` does `req->work.files = current->files;` with **no** increment of the `files_struct` refcount, so `files->count` stays artificially low even though a worker now holds the table. (2) `fdget()` has an optimization: when `atomic_read(&files->count) == 1` it returns the `struct file` *without* bumping the per-`file` refcount ("no refcnt increment if fd table isn't shared"). Because the worker shares the table while `files->count` still reads 1, `fdget()` wrongly believes the table is unshared and hands out a `file` pointer with no protective reference. The owning task can then free that `file` (e.g. via `IORING_OP_CLOSE`) while the worker still uses it — an effective refcount underflow producing a use-after-free on the `struct file`.

!!! warning
    The freed object is a `struct file` (the `filp` cache). Reclaiming the slot before the dangling worker access — paths include `execve()` of a setuid binary so the worker inherits a privileged `files_struct`, combined with `IORING_OP_FILES_UPDATE` to read root-owned fds — turns the UAF into arbitrary read/write and root.

## Walkthrough

From the GMO Flatt Security (Ryota Shiga) and ZDI analyses (ZDI-21-001):

1. Submit io_uring work so a worker holds `current->files` via `io_grab_files()` with no added reference.
2. Keep `files_struct.count == 1` so `fdget()` skips the per-`file` refcount on the worker's accesses.
3. Have the owning task run `IORING_OP_CLOSE` so the `struct file` is freed while the worker still references it through the unprotected path.
4. Use `userfaultfd` to stall the worker mid-operation and widen the race window; reclaim the freed `filp` slot with a controlled object and act on the dangling reference for LPE.

??? example "Affected versions and fix"
    Vulnerable: `fs/io_uring.c` in Linux 5.6 through 5.7 (after open/close-style file ops were added to io_uring). Fixed by commit `0f2122045b946241a9e549c2a76cea54fa58a7ff`, which takes a proper reference on `files_struct` when handing it to workers so `files->count > 1` and `fdget()` no longer skips refcounting.

## Detection

KASAN reports a use-after-free on a `struct file` reached from an io_uring worker around `IORING_OP_CLOSE`/`IORING_OP_FILES_UPDATE`. The 5.6–5.7 version range is the reliable indicator.

## Mitigation

Update to a fixed kernel (the fixing commit / 5.7+ stable backports). Later kernels redesigned io_uring's file-table handling; disabling unprivileged io_uring removes the path.

## References

- [CVE-2021-20226: a reference counting bug which leads to LPE in io_uring (GMO Flatt Security)](https://flatt.tech/research/posts/a-reference-counting-bug-which-leads-to-local-privilege-escalation-in-io-uring/)
- [CVE-2021-20226: A Reference-Counting Bug in the Linux Kernel io_uring Subsystem (Zero Day Initiative)](https://www.thezdi.com/blog/2021/4/22/cve-2021-20226-a-reference-counting-bug-in-the-linux-kernel-iouring-subsystem)
- [CVE-2021-20226 Detail (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2021-20226)
