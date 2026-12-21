# perf events race-condition LPE (CVE-2024-50264)

> A race between `connect()` and a POSIX signal in AF_VSOCK leaves a dangling `vsk->trans` pointer, freeing a `virtio_vsock_sock` object that a kworker still writes to — a use-after-free exploitable for local privilege escalation.

## Mechanism

!!! note "The invariant: a transport must not be reassigned while a worker still references it"
    AF_VSOCK sockets hold a transport object (`vsk->trans`, here a
    `virtio_vsock_sock`) that backs the connection's send/receive bookkeeping.
    The invariant is that this object stays alive as long as any kernel context —
    including the virtio TX/RX kworker — can still reach it.

    CVE-2024-50264 breaks that invariant via a race between the `connect()`
    syscall and a POSIX signal. If a signal interrupts a blocking `connect()`,
    the socket can transition into `TCP_CLOSING`; a second `connect()` with
    different parameters then drives `vsock_assign_transport()`, which frees the
    existing `virtio_vsock_sock` while a worker still holds a reference. The
    freed object is 80 bytes and lands in `kmalloc-96`. The bug was introduced in
    2016 by commit `06a8fc78367d` (v4.8) and is fixed by initializing
    `vsk->trans` to `NULL` so the stale pointer cannot be reused.

    The UAF write occurs when `virtio_transport_space_update()`, running in a
    kworker, writes 4-byte fields (`peer_buf_alloc`, `peer_fwd_cnt`) into the
    freed object. A practical constraint: the worker spins in `spin_lock_bh()`
    if the object's `tx_lock` field is non-zero, so the reclaiming spray must
    keep that field zero to avoid a hang. (The "perf/vsock" alias reflects how
    this UAF is often catalogued alongside perf-event race UAFs; the actual
    subsystem is virtio vsock.)

## Walkthrough

!!! warning "Authorized testing only"
    Reproduce only on a disposable VM with `vmw_vsock_virtio_transport` loaded.
    The bug is reachable by an unprivileged user with no namespace privileges.

The published analysis (Alexander Popov, PT SWARM) chains a signal-driven race
with a heap-spray reclaim:

```c
/* 1. interrupt a blocking connect() with a timer-fired signal so the socket
 *    drops into TCP_CLOSING without creating the paired object */
/* signal 33 (NPTL-reserved) is used to interrupt connect() cleanly */

/* 2. second connect() with a different svm_cid -> vsock_assign_transport()
 *    frees the virtio_vsock_sock (kmalloc-96) while a kworker still refs it */
struct sockaddr_vm addr2 = { .svm_family = AF_VSOCK, .svm_cid = OTHER_CID };
connect(s, (struct sockaddr *)&addr2, sizeof(addr2));   /* UAF window opens */
```

```text
# reclaim the freed kmalloc-96 chunk with a controlled object (msg_msg),
# keeping the byte at the tx_lock offset zero so the kworker does not hang;
# the kworker's 4-byte writes (peer_buf_alloc/peer_fwd_cnt) then corrupt the
# reclaimer for a write primitive.
```

??? example "Expected signal on a debug kernel"
    ```text
    BUG: KASAN: slab-use-after-free in virtio_transport_space_update+0x...
    Write of size 4 at addr ffff8881........ by task kworker/...
    Freed by task <pid>: kfree ... virtio_transport_destruct ... vsock_assign_transport
    ```
    Reliable exploitation must defeat `CONFIG_RANDOM_KMALLOC_CACHES` and
    `CONFIG_SLAB_BUCKETS`, typically via a page-level cross-cache attack.

## Detection

- KASAN slab-use-after-free in `virtio_transport_space_update()` written by a
  `kworker`, freed via `vsock_assign_transport()`/`virtio_transport_destruct()`.
- Unusual AF_VSOCK `connect()` storms interleaved with self-directed signals.

## Mitigation

- **Patch:** the upstream fix initializes `vsk->trans = NULL` in the transport
  assignment path, closing the dangling-pointer reuse. Apply distro backports.
- **Restrict vsock** where unused (containers/hypervisor guests): blacklist
  `vsock`/`vmw_vsock_virtio_transport`.
- **Slab hardening** (`CONFIG_RANDOM_KMALLOC_CACHES`, `CONFIG_SLAB_BUCKETS`)
  raises the bar but, absent `SLAB_VIRTUAL`, does not block cross-cache reclaim.

This UAF reclaim/cross-cache flow overlaps with [vsock UAF](vsock-uaf.md) and
[cross-cache attack](cross-cache-attack.md) grooming.

## References

- [PT SWARM — Kernel-hack-drill and a new approach to exploiting CVE-2024-50264](https://swarm.ptsecurity.com/kernel-hack-drill-and-a-new-approach-to-exploiting-cve-2024-50264-in-the-linux-kernel/)
- [Alexander Popov — Kernel-hack-drill and CVE-2024-50264](https://a13xp0p0v.github.io/2025/09/02/kernel-hack-drill-and-CVE-2024-50264.html)
- [Red Hat — CVE-2024-50264](https://www.rapid7.com/db/vulnerabilities/redhat_linux-cve-2024-50264/)
