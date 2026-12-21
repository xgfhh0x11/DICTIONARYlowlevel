# DirtyCred credential swap

> Convert any UAF/double-free into privilege escalation by freeing an unprivileged credential object and letting the kernel reallocate a privileged one of the same type into the freed slot — no data field is overwritten.

## Mechanism

DirtyCred (Lin, Wu, Xing — CCS 2022) is a generic, data-only technique that swaps an entire credential object for a privileged one of the same type, exploiting that the kernel stores privilege in well-known heap objects and reuses freed slots predictably. Two object families are targeted:

!!! note "struct cred"
    Referenced from `task_struct`, holding `uid`/`gid` etc. DirtyCred frees the current process's *unprivileged* `cred`, then causes the kernel to allocate a *privileged* `cred` into the same slot. `cred` objects live in the dedicated `cred_jar` slab cache (allocated with `GFP_KERNEL_ACCOUNT`); a privileged `cred` is produced when a setuid program runs and the kernel calls `commit_creds()` with root `uid`. The dangling reference then points at a root credential.

!!! note "struct file"
    Exploiting `f_mode` (`FMODE_WRITE`/`FMODE_READ`). The check `f_mode & FMODE_WRITE` in `vfs_write()` happens *before* the write. DirtyCred opens a writable file (passes the check), starts a slow write, then in the race window frees that writable `file` and opens a read-only sensitive file (e.g. `/etc/passwd`) so its `file` lands in the freed slot — the in-flight write now operates on the read-only file.

DirtyCred requires no KASLR/heap-pointer leak and is portable across kernels/architectures.

## Walkthrough

The `struct cred` variant:

```
1. Hold a dangling pointer to a cred object (from the UAF/double-free).
2. Free the current process's unprivileged cred.
3. Run a setuid binary (e.g. su / mount) so commit_creds() allocates a
   root cred from cred_jar into the reclaimed slot.
4. The dangling pointer now references a root credential -> the process
   acts as uid 0.
```

The `struct file` variant:

```
1. open() a writable file; vfs_write()'s f_mode & FMODE_WRITE check passes.
   Begin a write via writev().
2. Stall the write inside the kernel after the check using userfaultfd
   (page-fault hang) or FUSE / filesystem lock delays.
3. Trigger the bug to FREE the writable struct file.
4. open("/etc/passwd", O_RDONLY) -> a read-only struct file lands in the
   freed slot (filp/file slab cache).
5. The stalled write resumes and writes attacker bytes through the
   read-only file's struct file -> /etc/passwd is overwritten.
```

Demonstrated on CVE-2021-4154 (cgroup v1 fsconfig UAF) and CVE-2022-2588 (double-free in `route4_change()`).

## Mitigation

The paper proposes isolating privileged credential objects from unprivileged ones — separate caches / `vmalloc` with guard pages — so a freed unprivileged object's slot cannot be reclaimed by a privileged one. Detection is hard because the technique is data-only and leaves minimal artifacts.

## References

- [DirtyCred (Markakd/DirtyCred README)](https://github.com/Markakd/DirtyCred/blob/master/README.md)
- [What is DirtyCred and how can it be mitigated? (CrowdStrike)](https://www.crowdstrike.com/en-us/blog/what-is-the-dirtycred-exploit-technique/)
