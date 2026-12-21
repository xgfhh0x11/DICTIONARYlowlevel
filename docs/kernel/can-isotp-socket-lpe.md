# CAN ISOTP socket LPE (CVE-2021-32606)

> A race between `isotp_setsockopt()` and `isotp_bind()` in `net/can/isotp.c` leaves a CAN receiver registered on a freed socket, giving a use-after-free in `isotp_rcv()` and local root.

## Mechanism

!!! note "Setting a socket option that should be impossible after bind"
    The CAN **ISO-TP** protocol (`net/can/isotp.c`, ISO 15765-2) registers a per-socket receive callback when the socket is bound to a CAN interface. To keep that callback bookkeeping consistent, `isotp_setsockopt()` refuses to change options once the socket is bound — it checks `if (so->bound)` and rejects.

    The flaw is a **time-of-check/time-of-use race** between that check and `isotp_bind()` running on another thread:

    1. `isotp_setsockopt()` reads `so->bound` while the socket is still unbound, so the guard passes.
    2. `isotp_bind()` runs, registers a CAN receiver, and sets `so->bound = 1`.
    3. `isotp_setsockopt()` then completes its `copy_from_sockptr()`, writing `CAN_ISOTP_SF_BROADCAST` into the *now-bound* socket's flags.

    This produces an impossible state: a socket that **has a registered CAN receiver** but whose `CAN_ISOTP_SF_BROADCAST` flag says it should not. The invariant the unregister path relies on is broken. In `isotp_release()` the cleanup is gated on `if (so->bound && !(so->opt.flags & CAN_ISOTP_SF_BROADCAST))`; the corrupted flag makes that condition false, so the receiver is **never unregistered** even though `struct isotp_sock` is freed. A dangling callback now points at freed memory.

    The bug was introduced in 5.11-rc1 by commit `921ca574cd38`, which added `CAN_ISOTP_SF_BROADCAST` support, and affects kernels **5.11 through 5.12.2**.

## Walkthrough

??? example "Triggering the UAF"
    After the race leaves a registered-but-freed socket, any matching CAN frame reaches `isotp_rcv()` from soft-IRQ context, operating on the freed `struct isotp_sock`:

    - `isotp_rcv()` validates the frame and calls `check_pad()`; malformed padding drives it to call `sk_error_report(sk)`.
    - The attacker has reclaimed the freed allocation with a sprayed copy of `struct isotp_sock` in which the `sk_error_report` function pointer is overwritten.
    - The hijacked pointer performs a **stack pivot using `RDI`** — which holds the freed struct's address — landing on a ROP chain embedded in the same controlled allocation.
    - The ROP chain overwrites `modprobe_path`, so a subsequent execve of a bad-magic file runs an attacker binary as root.

```text
Thread A: setsockopt(..., CAN_ISOTP_SF_BROADCAST)  // passes !bound check
Thread B: bind(...)                                // registers rcv, sets bound=1
Thread A: copy_from_sockptr() writes BROADCAST flag // corrupts bound socket
          close()  -> isotp_release() skips unregister (flag is set)
                   -> struct isotp_sock freed, receiver still live
incoming CAN frame -> isotp_rcv() on freed sock -> UAF -> hijack sk_error_report
```

!!! warning "Modern mitigations are in scope, not a stop"
    The published exploitation tolerates SMEP/SMAP/KPTI by staying data-only/ROP, uses an unprivileged **user namespace** (`CONFIG_USER_NS`) to reach `AF_CAN`, a dmesg/WARN-based KASLR infoleak, and FUSE to widen the race window for reliability.

## Detection

- KASAN flags the use-after-free in `isotp_rcv()` on the freed `isotp_sock`.
- Unexpected `AF_CAN`/ISOTP socket usage from unprivileged namespaces is a strong anomaly on non-automotive systems.
- Monitor `modprobe_path` integrity and unexpected modprobe invocations.

## Mitigation

- Update to kernel **5.12.3 or later**, which fixes the setsockopt/bind ordering.
- Set `CONFIG_CAN_ISOTP=n` or blacklist the `can-isotp` module where unused.
- Disable unprivileged user namespaces (`kernel.unprivileged_userns_clone=0`) to remove the unprivileged reach to the CAN stack.

## References

- [nrb547/kernel-exploitation: CVE-2021-32606 CAN ISOTP local privilege escalation writeup](https://github.com/nrb547/kernel-exploitation/blob/main/cve-2021-32606/cve-2021-32606.md)
- [oss-security: net/can/isotp race condition leads to local privilege escalation (Norbert Slusarek)](https://www.openwall.com/lists/oss-security/2021/05/11/16)
