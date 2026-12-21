# RDS atomic_op_unmap_sg data-only attack (CVE-2022-3910)

> CVE-2022-3910 is an io_uring `IORING_OP_MSG_RING` refcount-underflow use-after-free: the handler drops a reference it does not own on a *fixed* (registered) file, freeing a `struct file` still live in the ring — exploitable as a file-based DirtyCred data-only attack.

!!! warning "Naming caveat"
    The alias "RDS / `atomic_op_unmap_sg`" does **not** match the public record. Every primary source for **CVE-2022-3910** describes an **io_uring `MSG_RING`** `struct file` refcount bug — there is no RDS (Reliable Datagram Sockets) or `atomic_op_unmap_sg` involvement. This note documents the real, verified vulnerability; the slug/alias are retained only for index continuity.

## Mechanism

!!! note
    **Why it works:** io_uring lets a process *register* (pin) files into a ring's fixed-file table so each request can reference a file by index instead of by fd, avoiding per-op `fget`/`fput`. The lifetime contract is that a fixed file's reference is owned by the **table for the ring's lifetime** and must never be dropped per-request. The `IORING_OP_MSG_RING` completion path violated this: it unconditionally called `io_put_file(req->file)` to avoid an errant IOPOLL of the request — even when `req->file` was a fixed file flagged `REQ_F_FIXED_FILE`. Each such op decrements a `file->f_count` it never incremented, so repeated MSG_RING ops drive the refcount to zero and free a `struct file` that the ring still points at: a use-after-free (CWE-416).

Because the freed object is a `struct file`, this is the ideal seed for a **data-only** attack (DirtyCred-style): you never corrupt a function pointer. You free a writable file under the kernel's nose, reclaim the slot with a *different* file (or a structure that aliases the privileged fields), and let an in-flight operation act on the swapped object — bypassing the access-mode check that was already passed on the original.

## Walkthrough

The fix and its inverse describe the exact trigger. Vulnerable completion logic:

```c
/* io_uring MSG_RING completion (pre-fix) */
/* put file to avoid an attempt to IOPOLL the req */
io_put_file(req->file);     /* drops f_count even for a FIXED file */
req->file = NULL;
```

The patch (commit `fc7222c3a9f5`, Jens Axboe) gates the put on ownership:

```c
-	io_put_file(req->file);
+	if (!(req->flags & REQ_F_FIXED_FILE))
+		io_put_file(req->file);
 	req->file = NULL;
```

Trigger sketch (concept):

```c
/* 1. register a file into the ring's fixed-file table */
int fd = open("/some/file", O_RDWR);
io_uring_register_files(&ring, &fd, 1);   /* index 0 now owns +1 on f_count */

/* 2. submit IORING_OP_MSG_RING repeatedly against fixed index 0
 *    (IOSQE_FIXED_FILE). Each completion does the unbalanced io_put_file(),
 *    decrementing f_count it does not own. */
for (;;) submit_msg_ring(&ring, /*fixed idx*/0);
/* 3. once f_count hits 0 the struct file is freed while still registered -> UAF */
```

??? example "File-based DirtyCred / data-only escalation (STAR Labs)"
    STAR Labs documented CVE-2022-3910 as a **file-based DirtyCred** primitive:

    - **Free:** repeated MSG_RING ops drive `f_count` to 0, freeing the `struct file` while io_uring still references it.
    - **Swap:** start a `write()` to a file opened `O_RDWR`; after the mode/permission check but before the write handler runs, reclaim the freed `struct file` slot via heap spray with a file that points at a privileged target.
    - **Widen the race:** `shmem` hole-punch / page-fault stalls enlarge the window for the reclaim spray.
    - **Land:** the privileged write hits `/proc/sys/kernel/modprobe` (`modprobe_path`), so the next `modprobe` trigger runs an attacker binary as root — demonstrated as a **containerd container escape** without disabling AppArmor.

Expected outcome: write access to a file/offset the calling process never had permission for, achieved without any control-flow hijack (SMEP/SMAP/KASLR are irrelevant to a pure data-only swap).

## Detection

- KASAN use-after-free reports referencing `io_msg_ring` / `io_put_file` and the `filp`/`files_cache` slab.
- Unexpected `struct file` refcount underflow warnings (`VFS: ... f_count`).
- Audit io_uring usage combining `IORING_OP_MSG_RING` with `IOSQE_FIXED_FILE`; rare in benign workloads.

## Mitigation

- Fixed upstream in **6.0-rc6**; stable backport in **5.19.11**. Affected: Linux **5.18.0 – 5.19.10**. Commit **`fc7222c3a9f5`** "io_uring/msg_ring: check file type before putting" (fixes `aa184e8671f0`).
- Restrict io_uring for untrusted workloads (`io_uring_disabled` sysctl on 6.6+, seccomp-filter `io_uring_setup`, or disable via `CONFIG_IO_URING=n`).
- Generic DirtyCred hardening (e.g. isolating `cred`/`file` allocations into separate caches) raises the bar for the reclaim step.

## References

- [CVE-2022-3910 — NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-3910)
- [io_uring/msg_ring: check file type before putting (kernel commit)](https://github.com/torvalds/linux/commit/fc7222c3a9f56271fba02aabbfbae999042f1679)
- [CVE-2022-3910 — Red Hat Bugzilla 2144960](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2022-3910)
- [A new method for container escape using file-based DirtyCred — STAR Labs](https://starlabs.sg/blog/2023/07-a-new-method-for-container-escape-using-file-based-dirtycred/)
