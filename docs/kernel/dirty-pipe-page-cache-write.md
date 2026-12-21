# Dirty Pipe page-cache write (CVE-2022-0847)

> A stale, uninitialized `PIPE_BUF_FLAG_CAN_MERGE` on a spliced page-cache pipe buffer lets an unprivileged process overwrite read-only files in the page cache.

## Mechanism

Dirty Pipe is an uninitialized-flag bug in `struct pipe_buffer`. Linux 4.9 added functions that allocate a new `pipe_buffer` but failed to initialize its `flags` member. This was benign until Linux 5.8 introduced the per-buffer flag `PIPE_BUF_FLAG_CAN_MERGE`, which tells the pipe code that a subsequent `write()` may *merge* into the existing buffer's backing page rather than allocating a fresh anonymous page.

!!! note
    Anonymous pipe writes use `anon_pipe_buf_ops` (mergeable, pipe owns the page); `splice()`-sourced file data uses `page_cache_pipe_buf_ops` and points at a **page-cache page**, which must never be merged into. The bug: when `splice()` loads file data into the pipe via `copy_page_to_iter_pipe()`, that function does not initialize `flags`, so a stale `PIPE_BUF_FLAG_CAN_MERGE` from a previous anonymous buffer remains set on a page-cache-backed buffer. A following `write()` then merges attacker data directly into the page cache of the spliced file. Since writing to a pipe performs no file-permission check and the page cache is kernel-writable, this overwrites read-only files, immutable files, read-only mounts, and read-only btrfs snapshots (it does not persist to disk and cannot extend file size or cross a page boundary).

## Walkthrough

Max Kellermann's PoC follows five steps:

```
1. Create a pipe.
2. Fill the pipe completely with arbitrary data (so every
   struct pipe_buffer on the ring gets PIPE_BUF_FLAG_CAN_MERGE set).
3. Drain the pipe (read all data back out — the flag stays set).
4. Splice one byte from the target file, at the offset just before
   the bytes you want to overwrite, into the pipe:
        splice(fd_target, &offset, pipe_w, NULL, 1, 0);
   copy_page_to_iter_pipe() never clears flags, so the stale
   PIPE_BUF_FLAG_CAN_MERGE is still set on that buffer.
5. write(pipe_w, payload, len);
   Instead of allocating a new pipe_buffer, the write merges into
   the page-cache page of the (read-only) target file.
```

The target file is opened `O_RDONLY` — no write permission is needed. Expected result: bytes of the read-only file's page cache are overwritten (e.g. injecting a root hash into `/etc/passwd`, or patching a setuid binary's cached bytes) → LPE to root.

## Mitigation

Fixed in Linux 5.16.11, 5.15.25, and 5.10.102 by properly initializing the `flags` member in `copy_page_to_iter_pipe()` (and `push_pipe()`). Affected kernels: 5.8 through the fix.

## References

- [The Dirty Pipe Vulnerability (Max Kellermann)](https://dirtypipe.cm4all.com/)
