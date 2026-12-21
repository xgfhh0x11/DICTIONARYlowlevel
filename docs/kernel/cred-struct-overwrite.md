# cred struct overwrite

> Directly zero the uid/gid fields of the current task's `struct cred` to escalate to root in place.

## Mechanism

Every `task_struct` holds two pointers: `const struct cred *real_cred` (objective context — who the task *is*) and `const struct cred *cred` (subjective context — who it *acts as*). The credential structure (`include/linux/cred.h`) begins:

```c
struct cred {
    atomic_long_t   usage;
    kuid_t  uid;    /* real UID */
    kgid_t  gid;    /* real GID */
    kuid_t  suid;   kgid_t  sgid;
    kuid_t  euid;   kgid_t  egid;
    kuid_t  fsuid;  kgid_t  fsgid;
    unsigned securebits;
    kernel_cap_t cap_inheritable, cap_permitted, cap_effective, cap_bset, cap_ambient;
    /* ... */
} __randomize_layout;
```

!!! note
    The eight id fields (`uid`…`fsgid`) are 4-byte `kuid_t`/`kgid_t` packed right after the 8-byte `usage` refcount. Zeroing them makes the task root for both filesystem and permission checks. This is the alternative to `commit_creds(prepare_kernel_cred(...))`: rather than allocating a new cred, you mutate the existing one in place — it needs an AAW plus a way to locate the cred.

## Walkthrough

1. Find `current` / `task_struct` — read the per-CPU `current_task`, walk from a leaked kernel object, or scan the kernel heap for your task's marker.
2. From `task_struct`, read `task->cred` (and usually also `real_cred`). A common heap-scan trick: tag your process with a unique cred by setting all eight ids to a sentinel via `setresuid`, then scan the slab for that pattern to find the live `cred` object.
3. Overwrite the 32 bytes of `uid,gid,suid,sgid,euid,egid,fsuid,fsgid` with zero using the AAW. Do **not** touch `usage` (the refcount lives before `uid`).

Expected: `getuid()` immediately returns 0 in the same process; spawn a root shell.

!!! warning
    `struct cred` is annotated `__randomize_layout`, so on kernels built with `CONFIG_RANDSTRUCT` the field offsets are randomized at build time and cannot be hardcoded — you must derive them or fall back to `commit_creds`. Overwriting `cred` without also handling `real_cred` can leave inconsistencies that some checks notice.

## Mitigation

`CONFIG_RANDSTRUCT` randomizes the cred field layout. Hardened allocators and pointer-authentication of credential objects (research-stage) aim to prevent forged/overwritten creds. The data-only nature makes this hard to detect at runtime.

## References

- [The Ultimate Aim of Kernel Exploitation - Process Credentials (ir0nstone)](https://ir0nstone.gitbook.io/notes/binexp/kernel/the-ultimate-aim-of-kernel-exploitation-process-credentials)
- [linux/include/linux/cred.h (torvalds/linux)](https://github.com/torvalds/linux/blob/master/include/linux/cred.h)
