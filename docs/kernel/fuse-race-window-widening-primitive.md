# FUSE race-window widening primitive

> Use a blocking FUSE `read` handler to freeze a kernel thread at the exact `copy_from_user`/`copy_from_sockptr` instruction, turning a tiny double-fetch/TOCTOU window into an arbitrarily long one.

## Mechanism

This is the [FUSE-based exploitation](fuse-based-exploitation.md) demand-paging hook applied specifically as a *window widener*. Race-prone kernel code (a double-fetch, or a check-then-use across a lock drop) assumes its two memory accesses are effectively atomic in wall-clock time. If one of those accesses targets a FUSE-backed page, the attacker's `read` callback decides when the access completes.

!!! note
    The invariant: between the kernel's *check* and its *use* of a user buffer, the attacker can insert an arbitrary delay by stalling the page fault. During that delay a second thread mutates the relevant state, so when the stalled access resumes it operates on attacker-changed data. The race is no longer probabilistic — its window is attacker-controlled.

!!! warning
    FUSE is preferred over `userfaultfd` for this because userfaultfd "doesn't catch remote memory accesses": faults the kernel takes on behalf of another context are not delivered to userfaultfd, but FUSE services them regardless.

## Walkthrough

CVE-2021-32606 (CAN ISOTP) is the canonical example — a TOCTOU between `isotp_setsockopt()` and `isotp_bind()`. Map the option buffer out of FUSE so the kernel's copy faults:

```c
fuse_fd = open("mnt/hello", O_RDWR);
opt = mmap(NULL, sizeof(struct can_isotp_options),
           PROT_READ|PROT_WRITE, MAP_SHARED, fuse_fd, 0);
/* thread A: setsockopt(sk, SOL_CAN_ISOTP, CAN_ISOTP_OPTS, opt, len)
 *           → kernel blocks in copy_from_sockptr() inside the FUSE read handler
 * thread B: isotp_bind() completes and registers the receiver
 * resume A: the copied option (CAN_ISOTP_SF_BROADCAST) lands on the bound socket */
```

The `hello_read()` handler sleeps ~2 s, freezing the kernel in `copy_from_sockptr()`; the racing `isotp_bind()` runs to completion; then the resumed copy writes the malicious flag into the already-bound socket.

??? example "Related family member"
    Project Zero's "Exploiting Recursion in the Linux Kernel" places a FUSE mapping at the end of a mapping chain to freeze a recursing kernel thread mid stack-overwrite, then resumes it by killing the FUSE server — the same widening idea against a different bug class.

## Detection

Kernel side, the underlying double-fetch is the detectable defect; syzkaller has double-fetch detection tooling. At runtime, a FUSE mount feeding a buffer into a security-sensitive syscall is the observable pattern.

## Mitigation

Eliminate double-fetch in the kernel: copy user data once, validate, then use; never re-fetch after checking. Restricting unprivileged FUSE mounts removes the widening primitive itself.

## References

- [FUSE for Linux Exploitation 101 (exploiter.dev)](https://exploiter.dev/blog/2022/FUSE-exploit.html)
- [CVE-2021-32606 write-up (nrb547)](https://github.com/nrb547/kernel-exploitation/blob/main/cve-2021-32606/cve-2021-32606.md)
- [Exploiting Recursion in the Linux Kernel (Project Zero)](https://projectzero.google/2016/06/exploiting-recursion-in-linux-kernel_20.html)
