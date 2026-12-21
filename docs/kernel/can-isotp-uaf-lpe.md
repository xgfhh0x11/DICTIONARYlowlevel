# CAN ISOTP UAF LPE (CVE-2021-32606)

> An unlocked `setsockopt` races `bind` on a CAN ISO-TP socket, leaving a dangling CAN receiver after the socket is freed — a use-after-free escalatable to root.

## Mechanism

In `net/can/isotp.c` (Linux 5.11–5.12.2), `isotp_setsockopt()` ran without `lock_sock()`. An attacker races a `setsockopt()` against `isotp_bind()` so that `CAN_ISOTP_SF_BROADCAST` is written into `so->opt.flags` of `struct isotp_sock` *after* the socket is already bound and a CAN receiver registered via `can_rx_register()` (`so->bound = 1`).

!!! note
    This yields an inconsistent socket: the flags claim broadcast-only (no receiver) while a live receiver is still registered. On close, `isotp_release()` skips `can_rx_unregister()` (guarded by `so->bound && !(so->opt.flags & CAN_ISOTP_SF_BROADCAST)`), so the `isotp_sock` is freed but the receiver stays registered. A later incoming CAN frame runs `isotp_rcv()` in softirq and dereferences the freed `isotp_sock` — a UAF, exploitable to LPE by controlling the freed object and the `sk->sk_error_report()` function pointer.

The fix ("can: isotp: prevent race between isotp_bind() and isotp_setsockopt()") refactors into `isotp_setsockopt_locked()` under `lock_sock()` and checks `SF_BROADCAST` under the lock in `isotp_bind()`.

## Walkthrough

Two `socket(PF_CAN, SOCK_DGRAM, CAN_ISOTP)` sockets, using FUSE to stall the copy mid-flight:

1. `setsockopt(fd, SOL_CAN_ISOTP, CAN_ISOTP_OPTS, ...)` on the unbound socket, with the option buffer backed by FUSE memory.
2. `copy_from_sockptr()` faults into the attacker's FUSE handler, which sleeps ~2s, freezing the copy.
3. During the window, `isotp_bind()` registers the receiver and sets `so->bound = 1`.
4. FUSE wakes; the copy completes, writing `SF_BROADCAST` into the now-bound socket's `so->opt.flags`.
5. Close socket 1 → `isotp_release()` skips `can_rx_unregister()`; the (~17,432-byte, page-allocator) `isotp_sock` is freed with a dangling receiver.
6. Send a CAN frame from socket 2 → `isotp_rcv()` on freed memory. Spray makes `so->ll.mtu == 16` to pass `skb->len != so->ll.mtu`; a malformed frame reaches `sk->sk_error_report(sk)` with the freed struct in RDI.

```c
// reclaim via setxattr spray; overwrite sk_error_report at offset 0x2b8
dst = (uint64_t *)(p + 0x2b8);
*dst = ROP_PUSH_RDI__JUNK__POP_RSP__RET + kaslr_offset;
```

The chain stack-pivots into the sprayed payload (offset `0x718`), writes `/tmp/x` into `modprobe_path`, then `do_task_dead()` halts the task cleanly. Executing a bad-magic file (`0xff 0xff 0xff 0xff`) triggers modprobe running `/tmp/x` as root → sudoers edit → root shell.

## Mitigation

Patch to mainline 5.12.x stable. No hardware or userns is needed — only an unprivileged user able to create `PF_CAN`/`CAN_ISOTP` sockets, so blacklisting autoload of `can-isotp`/`can` reduces attack surface. Restricting unprivileged FUSE mounts and enabling `STATIC_USERMODEHELPER` blunt the demonstrated chain.

## References

- [oss-security disclosure (Norbert Slusarek)](https://www.openwall.com/lists/oss-security/2021/05/11/16)
- [CVE-2021-32606 exploitation writeup (nrb547)](https://github.com/nrb547/kernel-exploitation/blob/main/cve-2021-32606/cve-2021-32606.md)
