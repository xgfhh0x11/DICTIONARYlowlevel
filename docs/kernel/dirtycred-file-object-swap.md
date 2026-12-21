# DirtyCred file-object swap

> The specific swap primitive of DirtyCred: free a writable `struct file` mid-write and reallocate the freed slot with a privileged read-only file so the kernel's approved write redirects into the privileged file.

## Mechanism

!!! note
    In one sentence: free the `struct file` of a **writable** file *after* its
    write-permission check has passed but *before* the data is written, then reclaim the
    same slab slot with the `struct file` of a **privileged read-only** file, so the
    pending write lands in the privileged file. The write itself was already approved
    against the writable file's `f_mode` (`FMODE_WRITE` / `FMODE_CAN_WRITE`); the swap
    exploits the gap between that check and the actual data store.

    `struct file` is allocated from the dedicated `filp_cache` slab (symbol `filp_cachep`).
    Two kernel layouts matter:

    - **Before Linux 4.13** `vfs_writev` ordered permission-check -> `import_iovec` ->
      write, so a userfaultfd page-fault during `import_iovec` paused execution between
      check and write (Jann Horn's CVE-2016-4557 approach).
    - **After 4.13** `import_iovec` moved ahead of the check, so the exploit moves to the
      filesystem layer: `generic_perform_write` pre-faults the user page via
      `iov_iter_fault_in_readable` before the filesystem write — a userfaultfd-able point —
      or, more robustly, two writers to the same file serialize on the ext4 inode lock
      (`inode_lock` in `ext4_buffered_write_iter`), giving a multi-second swap window.

## Walkthrough

```c
// Writer A holds the inode lock with a slow 4GB write (~dozens of seconds on HDD)
int big = open("/tmp/x", O_WRONLY);
write(big, buf, 4UL<<30);

// Writer B: victim writable file object — opened via a softlink so it lacks
// FMODE_ATOMIC_POS and does not stall in __fdget_pos on the shared position lock
int fd = open("/tmp/x_symlink", O_WRONLY);   // struct file -> filp_cache
write(fd, payload, len);                      // FMODE_WRITE check passes, blocks on inode_lock

// Free B's file via the heap bug, then place a privileged read-only file in the slot
trigger_uaf_free_file();                       // dangling filp_cache slot
int p = open("/etc/passwd", O_RDONLY);         // reclaims slot with read-only file

// A releases inode_lock -> B's approved write now stores into /etc/passwd
```

!!! warning
    The demonstrated write target in the literature is `/etc/passwd` (inject
    `hacker:x:0:0:root:/:/bin/sh`); overwriting a SUID *binary's contents* via file-swap is
    not a documented path — SUID abuse belongs to the **cred** variant (executing `su`,
    `mount`, `pkexec`, etc. to allocate a root `cred`). `f_cred`/`f_pos` are standard fields
    but are not paper-verbatim; only `f_mode`/`FMODE_*` are.

The same-file double-open raises the `file` refcount, which would normally engage the
`FMODE_ATOMIC_POS` position lock in `__fdget_pos`; opening writer B through a symlink avoids
that lock so the thread stalls only on the inode lock — the intended race window.

## Mitigation

DirtyCred's proposed defense isolates writable `file` objects (and root `cred`) into the
`vmalloc` region (`__alloc_file` -> `vzalloc`, `file_free_rcu` -> `kvfree`) so freed
writable-file pages never recycle into the unprivileged direct-mapped pool, breaking the
swap. Upstream relies instead on slab-cache separation and freelist hardening to make the
reclaim less deterministic.

## References

- [DirtyCred: Escalating Privilege in Linux Kernel (CCS '22)](https://zplin.me/papers/DirtyCred.pdf)
- [CVE-2021-4154 exploit and writeup (Markakd)](https://github.com/Markakd/CVE-2021-4154)
- [GitHub - Markakd/DirtyCred](https://github.com/Markakd/DirtyCred)
