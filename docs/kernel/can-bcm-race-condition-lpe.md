# CAN BCM race-condition LPE (CVE-2021-3609)

> A race between `bcm_release()` and the running `bcm_rx_handler()` in `net/can/bcm.c` frees `struct bcm_op`/`struct bcm_sock` while still in use, yielding a use-after-free and local root.

## Mechanism

!!! note "Teardown racing an in-flight RX callback"
    The Linux CAN **Broadcast Manager** (`net/can/bcm.c`) lets a socket register receive filters. When a matching CAN frame arrives, the core CAN layer invokes the socket's registered callback `bcm_rx_handler()` to process it. That callback runs from soft-IRQ / timer context, **asynchronously** from the owning process.

    The invariant a correct teardown must preserve is: *no callback may still be executing once the objects it touches are freed.* `bcm_release()` (the `close()` path) frees the per-filter `struct bcm_op` objects and ultimately `struct bcm_sock`, but does so **without fully synchronizing against an `bcm_rx_handler()` that is already mid-flight**. If a frame is delivered at the same instant the socket is closed, the handler dereferences memory the release path is concurrently freeing.

    The result is multiple use-after-frees on freed `bcm_op`/`bcm_sock` allocations. Because an unprivileged user can set this up entirely inside a user namespace on a virtual CAN interface, it is a reliable local-privilege-escalation primitive. The bug is long-lived: it is present from **kernel 2.6.25 through 5.13-rc6**.

## Walkthrough

The race is reproduced with two BCM sockets over a `vcan` interface:

```c
// 1. Unprivileged user namespace so an unpriv user reaches the CAN stack
unshare(CLONE_NEWUSER | CLONE_NEWNET);

// 2. Bring up a virtual CAN interface (vcan0)
//    ip link add dev vcan0 type vcan; ip link set vcan0 up

// 3. Open two CAN_BCM sockets, connect both to vcan0
int s1 = socket(AF_CAN, SOCK_DGRAM, CAN_BCM);
int s2 = socket(AF_CAN, SOCK_DGRAM, CAN_BCM);
connect(s1, ...vcan0...);
connect(s2, ...vcan0...);

// 4. On s1: RX_SETUP installs a receiver (allocates a struct bcm_op)
sendmsg(s1, /* bcm_msg_head with opcode = RX_SETUP */, 0);

// 5. On s2: send a frame matching s1's filter -> bcm_rx_handler() fires
sendmsg(s2, /* TX frame to s1's CAN id */, 0);

// 6. Concurrently close(s1) -> bcm_release() frees bcm_op / bcm_sock
//    while bcm_rx_handler() is still running -> UAF
close(s1);
```

The window is widened on **5.4-rc1 and later**, where commit `bf74aa86e111` switched BCM timers to `HRTIMER_MODE_SOFT`, making the asynchronous handler reliably collide with the release path.

??? example "From UAF to root"
    The freed `bcm_sock`/`bcm_op` slab object is reclaimed by attacker-controlled data (a heap spray of like-sized objects). Because `bcm_rx_handler()` and the BCM timer paths dereference function pointers and list links inside these structures, a controlled reallocation lets the attacker hijack control flow / corrupt adjacent state and pivot to a privilege-escalation payload (e.g. overwrite credentials or `modprobe_path`). See [use-after-free-heap-grooming](../primitive/use-after-free-heap-grooming.md) and [cross-cache-attack](cross-cache-attack.md) for the reclamation strategies.

## Detection

- Auditing CAN_BCM socket churn (rapid `RX_SETUP` + `close`) from unprivileged namespaces is anomalous on most systems that never use SocketCAN.
- KASAN builds catch the use-after-free immediately at `bcm_rx_handler()`.

## Mitigation

- Apply the upstream fix (merged before 5.13) that properly synchronizes BCM teardown against in-flight RX handling.
- Disable the CAN subsystem (`CONFIG_CAN`/`CONFIG_CAN_BCM=n`) on hosts that don't need it, or blacklist the `can-bcm` module.
- Restrict unprivileged user namespaces (`kernel.unprivileged_userns_clone=0`) to cut off the reach to `AF_CAN`.

## References

- [oss-security: CVE-2021-3609 — Race condition in net/can/bcm.c leads to local privilege escalation (Norbert Slusarek)](https://www.openwall.com/lists/oss-security/2021/06/19/1)
- [Ubuntu CVE-2021-3609 tracker](https://ubuntu.com/security/CVE-2021-3609)
