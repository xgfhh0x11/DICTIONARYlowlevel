# futex requeue Towelroot LPE (CVE-2014-3153)

> A logic flaw in the Linux `futex_requeue()` priority-inheritance path that leaves a dangling rt_waiter referencing freed kernel-stack memory — packaged by geohot as the Towelroot Android root.

## Mechanism

!!! note "The invariant that is broken"
    `futex_requeue()` in `kernel/futex.c` (Linux ≤ 3.14.5) fails to ensure the
    source and destination futex addresses differ and mishandles
    priority-inheritance (PI) requeue rules. Two logical flaws combine: a PI futex
    value can be released to 0 from userspace (falsely signalling availability),
    and a PI waiter can be improperly self-/double-requeued, violating the rule
    that only non-PI waiters requeue onto PI futexes. The result is a dangling
    `rt_waiter` node referencing kernel-stack memory that has gone out of
    scope — a kernel-memory-corruption primitive reachable by an unprivileged
    task.

## Walkthrough

Conceptual reproduction drawn from public CVE-2014-3153 writeups.

1. Lock a PI futex so subsequent acquisitions block.
2. Issue `FUTEX_WAIT_REQUEUE_PI` from a non-PI futex, creating a waiter whose
   `rt_waiter` lives on the kernel stack.
3. Requeue that waiter onto the PI futex with `FUTEX_CMP_REQUEUE_PI`.
4. Overwrite the PI futex value to 0 from userspace to spoof lock availability.
5. Self-requeue the PI waiter so it wakes without proper cleanup, leaving a
   corrupted / dangling list node into freed stack memory.
6. Reoccupy that kernel-stack region (e.g. via `sendmmsg`) with forged waiter
   structures, leak addresses to locate `thread_info`, overwrite `addr_limit`
   (see [addr_limit overwrite](addr-limit-overwrite-arbitrary-r-w.md)) to lift
   access restrictions, then zero the process `cred` UIDs/GIDs for root.

## Detection

- Processes issuing `FUTEX_CMP_REQUEUE_PI` / `FUTEX_WAIT_REQUEUE_PI` with
  identical source / destination uaddrs (the invalid case).
- Unusual `sendmmsg` / `recvmmsg` activity used for kernel-stack grooming
  alongside futex syscalls.
- Sudden UID/GID transition to 0 without a legitimate setuid path;
  `addr_limit` / cred tampering.
- On Android, a third-party app process spawning a root shell.
- Audit / seccomp logs flagging the futex op combination from unprivileged tasks.

## Mitigation

- Patch to a fixed kernel (upstream commit `e9c243a5a6de` adds a check that
  requeue source and destination futexes differ); kernels 3.14.6+ or with the
  backport are protected.
- Update Android devices to kernels built after June 2014.
- Use seccomp-bpf to restrict the dangerous futex requeue operations for
  untrusted processes.
- SMAP/SMEP and kernel-stack hardening raise the bar on the stack-reuse
  primitive.

## References

- [Exploiting CVE-2014-3153 (Towelroot) — Elon Gliksberg](https://elongl.github.io/exploitation/2021/01/08/cve-2014-3153.html)
- [CVE-2014-3153 — CVE Details](https://www.cvedetails.com/cve/CVE-2014-3153/)
