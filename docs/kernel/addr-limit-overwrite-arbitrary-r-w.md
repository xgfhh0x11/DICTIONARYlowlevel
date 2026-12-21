# addr_limit overwrite (set_fs KERNEL_DS) arbitrary R/W

> Overwrite the per-thread `addr_limit` to `KERNEL_DS` so `copy_to/from_user` accept kernel addresses, turning ordinary `read()`/`write()` into arbitrary kernel R/W.

## Mechanism

!!! note
    `set_fs()` sets a per-thread variable, `addr_limit`, marking the boundary between user
    and kernel space. `access_ok()` validates user accesses with a simple comparison
    against `addr_limit`. When `addr_limit` is `KERNEL_DS` (the full address range),
    `copy_from_user()` / `copy_to_user()` accept **kernel** addresses too. So if an
    attacker corrupts `addr_limit`, the access_ok check always passes and the usercopy
    helpers read/write kernel memory.

On x86_64 the field lives in `struct thread_struct` within `task_struct`, and
`access_ok()` resolves the bound via `user_addr_max()`:

```c
#define user_addr_max() (current->thread.addr_limit.seg)
```

## Walkthrough

The classic flow: find a write primitive that reaches `thread_info`/`task_struct`,
overwrite `addr_limit`, then use a syscall that calls usercopy on attacker-controlled
addresses. The `iovec`-based paths (`writev`/`readv`/`recvmsg`) are ideal because you
control both the kernel target (`iov_base`) and length (`iov_len`):

```c
/* after addr_limit has been corrupted to ~0 */
struct iovec iov[1];
iov[0].iov_base = (void *)KERNEL_TARGET_ADDR;   /* kernel address */
iov[0].iov_len  = LEN;
writev(pipe_fd[1], iov, 1);                      /* write into kernel memory */
/* recvmsg(... MSG_WAITALL ...) is used to block/synchronize the corruption */
```

!!! warning
    Set `addr_limit` to `0xFFFFFFFFFFFFFFFE`, **not** the literal `KERNEL_DS`
    (`0xFFFFFFFFFFFFFFFF` / `-1`). On ARM64 `do_page_fault()` checks
    `if (regs->orig_addr_limit == KERNEL_DS) die()`, so a value of exactly `-1` panics the
    kernel. `0xFFFFFFFFFFFFFFFE` is still large enough to cover all kernel addresses.

## Mitigation

- **set_fs() removal** (kernels ~5.10+): the entire `addr_limit` mechanism was removed
  and replaced by the `iov_iter` interface, so the helpers never need to "lie" about the
  user/kernel boundary — this deletes the attack vector outright. The original motivation
  was a class of bugs (e.g. CVE-2010-4258) where the kernel oopses between the paired
  `set_fs(KERNEL_DS)` / `set_fs(old_fs)` calls, leaving kernel memory user-writable.
- **PAN / UAO** (ARM64) and **SMAP** (x86) trap privileged access to user memory while
  `addr_limit == KERNEL_DS`, blunting the technique even before set_fs was removed.

## References

- [A farewell to set_fs()? (LWN.net)](https://lwn.net/Articles/722267/)
- [Exploitation — Android Kernel Exploitation](https://cloudfuzz.github.io/android-kernel-exploitation/chapters/exploitation.html)
