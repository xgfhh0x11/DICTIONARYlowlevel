# refcount memory management flaw (CVE-2021-26708)

> Multiple AF_VSOCK race conditions from wrong locking in `net/vmw_vsock/af_vsock.c`: a stale `vsk->transport` pointer cached before `lock_sock()` yields a 4-byte write into freed memory — Alexander Popov's "Four Bytes of Power" turned this into local root with SMEP/SMAP defeated.

## Mechanism

!!! note
    **Why it works:** with multi-transport support, an `AF_VSOCK` socket's `struct vsock_sock` carries a `transport` pointer that selects the backend (loopback, virtio, vmci...). The transport can be *reassigned* (e.g. on `connect()`/`setsockopt()`). Several functions read `transport = vsk->transport;` into a local **before** taking `lock_sock(sk)`, then use the local after acquiring the lock. Between the unlocked read and the lock, a concurrent thread can change `vsk->transport`, so the cached pointer is **stale** — pointing at a transport object (and its associated per-socket state) that has been torn down/freed. This is an improper-locking bug (CWE-667) that manifests as a use-after-free across five distinct race sites. Because the modules auto-load when an unprivileged user merely creates an `AF_VSOCK` socket, the surface is reachable without privilege.

The exploit-relevant primitive: the stale transport leads into `virtio_transport_notify_buffer_size()`, which executes `vvs->buf_alloc = *val;` — a controlled **4-byte (u32) write at offset 40** of a freed `struct virtio_vsock_sock`, where `*val` comes straight from `setsockopt(SO_VM_SOCKETS_BUFFER_SIZE)`. That is the "Four Bytes of Power."

## Walkthrough

`struct virtio_vsock_sock` is 64 bytes → **kmalloc-64**. The plan: free it, reclaim with a sprayed object whose security-critical field sits at offset 40, then apply the 4-byte write.

```c
/* 1. race connect()/setsockopt() on an AF_VSOCK socket so vsk->transport
 *    is reassigned/freed while a sibling op holds the stale local copy   */
int s = socket(AF_VSOCK, SOCK_STREAM, 0);
/* ... thread A: connect()  |  thread B: setsockopt(SO_VM_SOCKETS_BUFFER_SIZE) ... */
```

```c
/* 2. the stale-transport path reaches: */
vvs->buf_alloc = *val;      /* 4-byte write @ off 40 of FREED virtio_vsock_sock */
```

??? example "Popov's full chain (Fedora 33 Server, x86_64)"
    1. **Free + reclaim:** free the `kmalloc-64` `virtio_vsock_sock`, spray `struct msg_msg` (System V message queues, 16-byte `mtext`) to reclaim the slot. The 4-byte write lands on the low bytes of `msg_msg.security` (offset 40).
    2. **Timing:** `setxattr()` + `userfaultfd()` (Vitaly Nikolenko's technique) stalls `copy_from_user()` at a page boundary just before the overwrite, making the race deterministic.
    3. **Arbitrary read:** corrupt `msg_msg` (`m_ts`, `next`) to point at a chosen kernel address, then `msgrcv()` with **`MSG_COPY`** (needs `CONFIG_CHECKPOINT_RESTORE`) to copy kernel memory to userspace without dequeuing.
    4. **Arbitrary write:** spray ~2800-byte UDP packets → `struct sk_buff` in kmalloc-4k; corrupt `skb_shared_info.destructor_arg` to a fake `ubuf_info`, hijacking the destruction `callback`.
    5. **KASLR:** read the `sk_write_space` pointer (== `sock_def_write_space`) and subtract its no-ASLR address to recover the slide.
    6. **SMEP/SMAP bypass:** kernel-only ROP — gadget `mov rdx,[rdi+8]; mov [rdx+rcx*8],rsi; ret` runs in kernel space dereferencing only kernel pointers, used to zero credential fields → uid/gid 0.

!!! warning
    The CVE covers **five** race sites; the public exploit weaponizes one (the `setsockopt`/`connect` transport-reassignment UAF). The numeric offsets above are from the writeup summary — re-check against Popov's original page before relying on them.

## Detection

- KASAN use-after-free in `net/vmw_vsock/af_vsock.c` / `virtio_transport_*`.
- `AF_VSOCK` socket activity from unprivileged users combined with rapid `connect()`/`setsockopt(SO_VM_SOCKETS_BUFFER_SIZE)` churn.
- `userfaultfd` + `setxattr` race patterns and `msgrcv(MSG_COPY)` usage are common to this exploit family.

## Mitigation

- Fixed in **Linux 5.10.13** by commit **`c518adafa39f`** "vsock: fix the race conditions in multi-transport support" (Alexander Popov; committer Jakub Kicinski). The fix moves every `transport = vsk->transport;` read to **after** `lock_sock(sk)`:

```c
-  const struct vsock_transport *transport = vsk->transport;
+  const struct vsock_transport *transport;
+
   lock_sock(sk);
+
+  transport = vsk->transport;
```

- Introduced by `c0cfa2d8a788` ("vsock: add multi-transports support") and `6a2c0962105a`, present from v5.5-rc1. Affected: **5.5 – 5.10.12**.
- Defense-in-depth: blacklist `vsock`/`vmw_vsock_virtio_transport` modules where not needed; restrict `userfaultfd` (`vm.unprivileged_userfaultfd=0`) and disable `CONFIG_CHECKPOINT_RESTORE` to break the `MSG_COPY` arbitrary read.

## References

- [Four Bytes of Power: Exploiting CVE-2021-26708 in the Linux kernel — Alexander Popov](https://a13xp0p0v.github.io/2021/02/09/CVE-2021-26708.html)
- [vsock: fix the race conditions in multi-transport support (kernel commit)](https://github.com/torvalds/linux/commit/c518adafa39f37858697ac9309c6cf1805581446)
- [oss-sec: Exploitable vulnerabilities in AF_VSOCK implementation](https://seclists.org/oss-sec/2021/q1/113)
- [CVE-2021-26708 — NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-26708)
