# Unbalanced set_fs oops addr_limit leak (CVE-2010-4258)

> A kernel oops that occurs while `addr_limit` is still `KERNEL_DS` lets `do_exit`'s `clear_child_tid` write zero a NULL to an arbitrary kernel address, turning a NULL-deref DoS into root.

## Mechanism

`set_fs()` overrides the user/kernel address split for the *current task* by writing `current_thread_info()->addr_limit`. Under `set_fs(KERNEL_DS)`, `access_ok()` always returns true, so the usual user-pointer copy helpers (`put_user`, `copy_to_user`) will happily touch kernel addresses. Kernel code that calls `set_fs(KERNEL_DS)` is expected to *balance* it with `set_fs(old_fs)` before returning to userspace.

!!! note
    The invariant is balance: every `set_fs(KERNEL_DS)` must be undone. CVE-2010-4258 breaks this because `do_exit()` (run when a thread oopses) executes **in the same task context — including the active `addr_limit` override**. If a recoverable bug (a BUG/NULL-deref/page fault) is provoked while `KERNEL_DS` is set, the task dies via `do_exit()` with `access_ok` effectively disabled. During teardown, `mm_release()` honors `CLONE_CHILD_CLEARTID` by doing `put_user(0, tsk->clear_child_tid)`. With `access_ok` neutered, that write lands at *any* address — an arbitrary `*ptr = 0` (NULL-write) primitive in kernel space.

The fix (commit `e0e817392b9a`, "Fix pktcdvd ioctl dev_minor range check" era cleanup plus the `do_exit` guard `if (unlikely(in_atomic()))`... and notably the addr_limit check on syscall return) forces `addr_limit` back to `USER_DS` and refuses the clear-child-tid write when not in `USER_DS`.

## Walkthrough

The public "Full-Nelson" exploit by Dan Rosenberg chains three Nelson-Elhage bugs; CVE-2010-4258 supplies the arbitrary-write, CVE-2010-3849/3850 (Econet) supplies the oops under `KERNEL_DS`.

1. Resolve `commit_creds` / `prepare_kernel_cred` (and a target function-pointer slot, e.g. an ops table) from `/proc/kallsyms` or the symbol DB.

2. Build a userspace payload page that calls the privesc primitive:

```c
void __attribute__((regparm(3))) getroot(void) {
    commit_creds(prepare_kernel_cred(0));   // -> uid 0
}
```

3. `clone()` a child whose `clear_child_tid` points at the kernel ops-table entry we want to NULL:

```c
clone(trigger, child_stack,
      CLONE_VM | CLONE_CHILD_CLEARTID | SIGCHLD,
      NULL, NULL, NULL, /* ctid = */ target_kernel_addr);
```

4. Inside `trigger()`, provoke the Econet NULL-deref via `sendmsg`/`splice` *while `set_fs(KERNEL_DS)` is active in that path*. The bug oopses; the thread enters `do_exit()` with `KERNEL_DS` still set.

5. `mm_release()` runs `put_user(0, clear_child_tid)` → writes `0` to `target_kernel_addr`. The NULL'd ops-table entry now points to address 0, where we `mmap` the trampoline to `getroot()`.

6. Re-enter the kernel path that calls through the clobbered pointer → executes `getroot()` in ring 0 → root shell.

??? example "Expected effect"
    ```
    $ id
    uid=1000(user) gid=1000(user) ...
    $ ./full-nelson
    [*] Resolving kernel symbols...
    [*] Triggering oops under KERNEL_DS...
    [*] Got root!
    # id
    uid=0(root) gid=0(root)
    ```

## Detection

Look for kernel oops/BUG messages immediately preceding a privilege change, and for `addr_limit`/`USER_DS` mismatch warnings on syscall return (modern kernels WARN). A process repeatedly clone-ing with `CLONE_CHILD_CLEARTID` and a `ctid` pointer outside its address space is anomalous.

## Mitigation

- Patched in 2.6.36.2 / vendor backports: `addr_limit` is restored and the clear-child-tid write is gated on `USER_DS`.
- The structural fix is **removing `set_fs()` entirely** — mainline did this across 5.x (`CONFIG_SET_FS=n`), eliminating the addr_limit override and this whole bug class.
- Defense in depth: KASLR + `kptr_restrict` (raise leak cost), and disabling exotic protocols (Econet) shrinks the oops-under-`KERNEL_DS` surface.

## References

- [CVE-2010-4258: Turning denial-of-service into privilege escalation — Nelson Elhage](https://blog.nelhage.com/2010/12/cve-2010-4258-from-dos-to-privesc/)
- [CVE-2010-4258 skeleton exploit (skeleton-nelson.c) — zx2c4 git](https://git.zx2c4.com/CVE-2010-4258/tree/skeleton-nelson.c)
- [Full-Nelson.c — Exploit-DB EDB-ID 15704](https://www.exploit-db.com/exploits/15704)
- [Red Hat — CVE-2010-4258](https://access.redhat.com/security/cve/cve-2010-4258)
