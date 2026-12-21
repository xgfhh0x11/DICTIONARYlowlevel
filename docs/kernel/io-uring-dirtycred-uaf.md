# io_uring DirtyCred UAF (CVE-2022-2602)

> A race between io_uring registered files and the AF_UNIX SCM garbage collector frees a `struct file` that io_uring is still using, giving a UAF that is converted to root with DirtyCred file exploitation.

## Mechanism

io_uring lets an application register file descriptors in its context with `IORING_REGISTER_FILES`. When those io_uring fds are themselves passed over an AF_UNIX socket, they become subject to the kernel's SCM garbage collector (`unix_gc`), which reclaims unreachable file references.

!!! note
    The UAF happens when an io_uring request is being processed on a registered file and `unix_gc` runs concurrently, freeing the io_uring fd and its registered `struct file` objects out from under the in-flight request. The cleanup path runs `unix_release` → `unix_release_sock` → `unix_gc`. The freed object is a `struct file` from the `filp` cache.

!!! warning
    Permission on a file is checked once, before the write path executes. By holding the kernel between that check and the actual write, an attacker can have the checked file freed and replaced — the basis of DirtyCred.

## Walkthrough

Applying [DirtyCred file exploitation](dirtycred-file-exploitation.md) to the io_uring UAF:

1. Register a writable temporary file with io_uring and issue an `IORING_OP_WRITEV` against it.
2. Trigger `unix_gc` (by closing the relevant AF_UNIX socket) so the registered `struct file` is freed mid-request.
3. Open a read-only file (e.g. `/etc/passwd`); the freed `filp` slot is reclaimed by the read-only file's `struct file`.
4. The in-flight write, whose permission was validated against the original writable file, now executes against the read-only file — writing through it. File locking (`inode_lock` in the `ext4_buffered_write_iter` path) is used to pause the kernel thread between permission validation and write execution.

Discovered by Thadeu Lima de Souza Cascardo; "the vulnerability is a use-after-free that happens when an io_uring request is being processed on a registered file and the Unix GC runs and frees the io_uring fd and all the registered fds." The fix makes Unix GC ignore io_uring registered files.

## Detection

KASAN reports a use-after-free on a `struct file` in the io_uring submission path during `unix_gc`. Affected kernels run up to 6.0.19.

## Mitigation

Update to a fixed kernel; the patch prevents the garbage collector from freeing files still referenced by io_uring. Disabling io_uring for unprivileged users (`/proc/sys/kernel/io_uring_disabled` on newer kernels) removes the attack surface. Generic DirtyCred hardening (isolating privileged `file` objects) blunts the conversion step.

## References

- [CVE-2022-2602: DirtyCred File Exploitation applied on an io_uring UAF (Hacktive Security)](https://www.hacktivesecurity.com/blog/2022/12/21/cve-2022-2602-dirtycred-file-exploitation-applied-on-an-io_uring-uaf/)
- [Linux Kernel DirtyCred File Exploitation applied on an io_uring UAF (1day.dev)](https://1day.dev/notes/Linux-Kernel-DirtyCred-File-Exploitation-applied-on-an-io_uring-UAF-CVE-2022-2602/)
