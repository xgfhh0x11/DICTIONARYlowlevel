# Packet socket race-within-a-race (CVE-2025-38617)

> A race between `packet_set_ring()` and `packet_notifier()` in AF_PACKET, rooted in conditionally zeroing `po->num`, gives a use-after-free on the ring buffer that an unprivileged user (CAP_NET_RAW via userns) can chain into full privilege escalation.

## Mechanism

!!! note
    When `packet_set_ring()` tears down or reconfigures a ring, it must keep the socket
    *unhooked* from packet delivery for the whole critical section. The original code only
    zeroed `po->num` (the bound protocol number) when the socket was already running:

    ```c
    if (was_running) {
        WRITE_ONCE(po->num, 0);
        __unregister_prot_hook(sk, false);
    }
    ```

    If the interface was *down* at this point, `po->num` keeps its non-zero value. After
    `packet_set_ring()` releases `po->bind_lock`, a concurrent `NETDEV_UP` event runs
    `packet_notifier()`, sees a non-zero `po->num`, and calls `register_prot_hook()` — re-hooking
    the socket for delivery *while the ring is being freed/reconfigured*. Packets then reach
    `tpacket_rcv()`, which writes into a ring buffer that `packet_set_ring()` is concurrently
    freeing: a page-level use-after-free.

The bug dates to Linux 2.6.12 (2005) and was fixed in 6.16.

## Walkthrough

"A race within a race" describes the two nested windows the public exploit (Quang Le / Calif,
Google kernelCTF) chains:

1. **Outer race** — between `packet_set_ring()` dropping `po->bind_lock` and re-taking the next
   lock, `packet_notifier()` re-hooks the socket because `po->num` was not zeroed.
2. **Inner race** — with the socket re-hooked, an incoming packet drives `tpacket_rcv()` to
   write into the ring exactly as `packet_set_ring()` frees it.

To turn a nanosecond window into a usable one, the exploit widens it (a barrier-style trick):
make a ring-buffer lock holder *sleep* so "the time between lock release and next acquisition
becomes predictable and stretchable" — e.g. forcing `tpacket_snd()` to hold `po->pg_vec_lock`
across a ~1s `wait_for_completion_interruptible_timeout()` via `SO_SNDTIMEO`.

??? example "Stages reported in the writeup"
    - **Stage 0 — widen the window** with the sleeping-lock-holder barrier.
    - **Stage 1 — heap overflow:** reclaim the freed ring with smaller blocks; stale metadata
      makes `tpacket_rcv()` write past a block, landing an 8-byte write on an adjacent
      `simple_xattr` size field (8192 → 65536), creating an oversized read/write.
    - **Stage 2/3 — pgv overlap:** overwrite a `pgv` array entry with a kernel address and build
      two overlapping ring buffers (a "master" whose blocks overlay a "puppet" buffer's pgv),
      yielding arbitrary page-aligned kernel R/W via the mmap'd ring.
    - **Stage 4 — KASLR bypass:** leak a pipe buffer array, locate `anon_pipe_buf_ops`, derive
      the kernel base.
    - **Stage 5 — privesc:** overwrite the `__do_sys_kcmp()` handler with shellcode that swaps
      the caller's creds to `init_cred` and fs to `init_fs`.

!!! warning
    The exploit explicitly defeats modern hardening: `CONFIG_RANDOM_KMALLOC_CACHES` is bypassed
    because both `pgv` arrays come from the *same* `kcalloc()` in `alloc_pg_vec()` (identical
    cache hash), and `CONFIG_SLAB_VIRTUAL` is bypassed by using *same-type* reclamation
    (ring buffers reclaiming ring buffers), so virtual-address ranges stay consistent.

## Detection

Concurrent ring reconfiguration with `NETDEV_UP` churn, AF_PACKET use from namespaced
unprivileged contexts, and `SO_SNDTIMEO` + blocking `tpacket_snd()` patterns are anomalous.

## Mitigation

- Fixed upstream (commit `01d3c8417b9c`) by making the state update **unconditional** — always
  `WRITE_ONCE(po->num, 0)` before the `was_running` check — so `packet_notifier()` always sees
  `po->num == 0` and cannot re-hook during the window.
- Block unprivileged user namespaces to deny the `CAP_NET_RAW` entrypoint; keep kernels >= 6.16.

## References

- [A Race Within A Race: Exploiting CVE-2025-38617 (Calif blog)](https://blog.calif.io/p/a-race-within-a-race-exploiting-cve)
- [CVE-2025-38617 (Ubuntu security tracker)](https://ubuntu.com/security/CVE-2025-38617)
- [CVE-2025-38617 (SUSE security)](https://www.suse.com/security/cve/CVE-2025-38617.html)
