# struct file spray

> Open many file descriptors to flood the dedicated `filp` slab cache with fresh `struct file` objects, reclaiming a freed `struct file` slot to swap in a controlled or privileged file (the core primitive behind file-based DirtyCred).

## Mechanism

!!! note
    Each open file is backed by a `struct file`, allocated from a **dedicated slab cache named
    `filp` (`filp_cachep`)** — not a generic `kmalloc-N` cache — so reclaim must come from
    another `struct file` allocation rather than an arbitrary heap object. The relevant fields
    are `f_op` (pointer to the `file_operations` table that selects which handler runs per
    operation), `f_mode` (access-mode bits, including read/write permission), and `f_count`
    (refcount). The spray exploits a UAF/double-free on a `struct file`: free the vulnerable
    object, then issue many `open()` calls to reclaim the freed slot with a `struct file` for a
    *privileged* target. Because a permission check such as `!(file->f_mode & FMODE_WRITE)` is
    evaluated at one point but the write handler resolves the (now-swapped) file later, an
    attacker can pass the check on a writable file yet have the privileged file underneath.

## Walkthrough

1. Spray with many `open()` calls — each `open()` produces a **new** `struct file` allocation
   in `filp_cachep`:

```c
for (int i = 0; i < N; i++)
    fd[i] = open("/some/target", O_RDONLY);   /* each = one fresh struct file */
```

   Note: `dup()` does **not** allocate a new `struct file`; it only increments `f_count` on the
   existing one, so it is *not* a spray primitive.
2. Trigger the UAF/double-free so the vulnerable `struct file` is freed back to `filp_cachep`.
3. Re-spray `open()` to reclaim the freed chunk with a controlled / privileged file (the filp
   cache is heavily exercised by file and socket operations, so reclaim is reliable).
4. Exploit the swap: the `f_mode` / `f_op` / `f_cred` of the reclaimed object differ from what
   the earlier permission check validated, enabling a privileged write (e.g. to
   `/proc/sys/kernel/modprobe`) or a hijacked file operation.

!!! warning
    `struct file` lives in its own cache, so a generic `kmalloc` spray cannot reclaim it — the
    reclaim allocation must itself be a `struct file` (open of a target file). A page-level
    cross-cache step is needed to reclaim it with a *different* object type.

## Mitigation

- The dedicated `filp_cachep` is itself a partial defense — it limits cross-type reclaim.
- `CONFIG_SLAB_FREELIST_HARDENED` / `CONFIG_SLAB_FREELIST_RANDOM` complicate deterministic
  reclaim.
- DirtyCred-class mitigations isolate privileged credential/file objects (e.g. virtual
  isolation separating elevated `struct cred` / `struct file`).

## References

- [A new method for container escape using file-based DirtyCred (STAR Labs)](https://starlabs.sg/blog/2023/07-a-new-method-for-container-escape-using-file-based-dirtycred/)
- [Beyond Control: Novel File System Objects for Data-Only Attacks on Linux (arXiv)](https://arxiv.org/html/2401.17618v2)
