# AF_PACKET version-toggle signedness OOB (CVE-2021-26708)

> "Four Bytes of Power": CVE-2021-26708 is a virtual-sockets (vsock) multi-transport race that yields a 4-byte write into a freed object, escalated to root R/W. (The "AF_PACKET version-toggle" alias is a mislabel.)

## Mechanism

!!! note
    Despite the alias, **CVE-2021-26708 is not in AF_PACKET** — it is a set of race
    conditions in the virtual sockets subsystem (`net/vmw_vsock/af_vsock.c`) introduced by
    VSOCK multi-transport support. `vsock_stream_setsockopt()` copies
    `transport = vsk->transport` into a local **before** taking `lock_sock(sk)`. During the
    race window a concurrent `vsock_assign_transport()` calls
    `vsock_deassign_transport()`, freeing the transport and setting `vsk->transport = NULL`
    — leaving the local `transport` dangling, a **use-after-free**. The fix moves the read
    to **after** `lock_sock(sk)`.

## Walkthrough

The initial corruption is a controlled 4-byte write into freed memory: `buf_alloc`, a
`u32` at **offset 40** of a 64-byte `kmalloc-64` object (`struct virtio_vsock_sock`),
written via `virtio_transport_notify_buffer_size()` — hence "Four Bytes of Power."

Reported escalation chain:

```text
1. Race vsock_stream_setsockopt vs vsock_assign_transport  -> UAF (4-byte write)
2. Corrupt msg_msg.security pointer                        -> arbitrary free
3. Reclaim via setxattr() + userfaultfd() heap spray       -> UAF on msg_msg
4. Arbitrary read of kernel memory  (leak vsock_sock)
5. UAF on sk_buff in kmalloc-4k                            -> arbitrary write
6. Plant ROP gadget in skb_shared_info.destructor_arg
7. Zero euid/egid in struct cred                           -> root
```

!!! warning
    The bug autoloads the vsock module on demand, so triggering it does not require vsock
    to be preloaded — `MODHARDEN` (preventing automatic module autoload) is one of the few
    config knobs that blunts reachability.

## Detection

The race triggers vsock module autoload and rapid `setsockopt`/transport churn on
`AF_VSOCK` sockets — an unusual pattern for unprivileged processes.

## Mitigation

Defenses called out in the writeup:

- **SLAB_QUARANTINE** heap quarantine to delay slot reuse.
- `kernel.dmesg_restrict=1` (blocks the `/dev/kmsg` infoleak step).
- `vm.unprivileged_userfaultfd=0` (blocks the `userfaultfd` spray).
- **MODHARDEN** (prevents automatic vsock module autoload).
- **CFI** (defeats the ROP step; SMEP/SMAP were bypassed with a single gadget).
- Fix: relocate the `transport` read after `lock_sock()`.

## References

- [Four Bytes of Power: Exploiting CVE-2021-26708 in the Linux kernel (Alexander Popov)](https://a13xp0p0v.github.io/2021/02/09/CVE-2021-26708.html)
