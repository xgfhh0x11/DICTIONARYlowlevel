# AF_PACKET TPACKET_V3 ring buffer heap OOB write (CVE-2017-7308)

> A signedness error in `packet_set_ring()`'s block-size validation lets an attacker pass an oversized `tp_sizeof_priv`, producing a controlled-offset, controlled-size heap out-of-bounds write.

## Mechanism

!!! note "Root cause: a signed cast that hides an unsigned underflow"
    A `TPACKET_V3` ring is described by `tpacket_req3` fields the user supplies:
    `tp_block_size`, `tp_frame_size`, and `tp_sizeof_priv` (per-block private area).
    `packet_set_ring()` must guarantee the invariant that each block is large enough
    to hold its private region plus the block descriptor header — i.e.
    `tp_block_size >= BLK_PLUS_PRIV(tp_sizeof_priv)`.

    The original check computed `tp_block_size - BLK_PLUS_PRIV(tp_sizeof_priv)` in
    **unsigned** arithmetic and then cast the result to `(int)` for the `<= 0`
    comparison. If `tp_sizeof_priv` has its high bit set (e.g. `0x80001000`), the
    subtraction underflows to a large unsigned value like `0x7fffffd0`, which as a
    signed `int` is positive — so the guard passes. The oversized value is later
    truncated to 16 bits when stored in `blk_sizeof_priv`, so `nxt_offset` (the
    write destination within a block) and `max_frame_len` no longer match the real
    block bounds. The attacker thereby gains **controlled offset and controlled
    size** for an out-of-bounds write (CWE-681 → CWE-787) on the kernel heap.

## Walkthrough

Andrey Konovalov's Project Zero analysis ("Exploiting the Linux kernel via packet
sockets") documents the exact validation flaw in `packet_set_ring()` in
`net/packet/af_packet.c`. The vulnerable guard:

```c
/* vulnerable: unsigned underflow hidden behind an (int) cast */
if (po->tp_version >= TPACKET_V3 &&
    (int)(req->tp_block_size -
          BLK_PLUS_PRIV(req_u->req3.tp_sizeof_priv)) <= 0)
        goto out;
```

The fix performs the `BLK_PLUS_PRIV` arithmetic in 64-bit and compares without the
lossy signed cast, so a huge `tp_sizeof_priv` can no longer wrap below the block
size:

```c
/* fixed: compute in u64, no signedness trick */
if (po->tp_version >= TPACKET_V3 &&
    req->tp_block_size <=
          BLK_PLUS_PRIV((u64)req_u->req3.tp_sizeof_priv))
        goto out;
```

??? example "How the bad value propagates to the write"
    With the guard bypassed, `tp_sizeof_priv` is truncated into the 16-bit
    `blk_sizeof_priv`. That truncated value feeds `BLK_HDR_LEN`/`nxt_offset`
    computations used by `prb_fill_curr_block()` / `tpacket_rcv` when a frame is
    committed to the ring. Because the private-area size the kernel believes in no
    longer reflects the bytes actually reserved, the frame copy lands past the
    block — a heap overflow whose offset within (and beyond) the block the attacker
    chose. Konovalov's writeup chains this with packet-socket heap grooming
    (`packet_sock`/`pgv` page allocations) and a `timer_list`/function-pointer
    overwrite to reach kernel code execution.

!!! warning "Gated by CAP_NET_RAW, but reachable via user namespaces"
    Creating the packet socket needs `CAP_NET_RAW`. On distros that permit
    unprivileged user namespaces, an ordinary user obtains that capability inside a
    userns and reaches the bug — the practical attack surface that made this a
    notable LPE on kernels up to 4.10.6.

## Detection

- **KASAN**: `BUG: KASAN: slab-out-of-bounds … in packet_set_ring` /
  `prb_fill_curr_block` (or `tpacket_rcv`) with a write access — the canonical
  debug splat.
- **Syscall telemetry**: detect `socket(AF_PACKET, …)` followed by
  `setsockopt(PACKET_VERSION, TPACKET_V3)` and a `PACKET_RX_RING` request whose
  `tp_sizeof_priv` is implausibly large (high bit set / values like `0x80000000`+).
  No legitimate application sets a multi-gigabyte per-block private area.
- **Userns correlation**: an `unshare(CLONE_NEWUSER|CLONE_NEWNET)` immediately
  preceding `AF_PACKET` usage by an unprivileged process is a strong precursor
  signal in audit logs.
- **Crash signature**: on production kernels, SLUB redzone/list corruption or a GPF
  after ring setup; EDRs may instead catch the post-corruption
  [commit_creds](commit-creds.md) effect (sudden uid-0 child).

## Mitigation

- **Upstream fix**: commit `2b6867c2ce76` (*"net/packet: fix overflow in check for
  priv area size"*), released in v4.11 and backported through stable
  (≤ 4.10.6 affected). Update the kernel.
- **Disable unprivileged user namespaces** to remove the unprivileged path to
  `CAP_NET_RAW`: `sysctl kernel.unprivileged_userns_clone=0` or
  `user.max_user_namespaces=0`.
- **Attack-surface reduction**: deny `AF_PACKET` via seccomp / systemd
  `RestrictAddressFamilies=` for services that don't need raw sockets.
- **Defense-in-depth**: `CONFIG_SLAB_FREELIST_HARDENED`, structure layout
  randomization, and KASLR raise exploitation cost for the controlled write.

## References

- [Project Zero — Exploiting the Linux kernel via packet sockets (Andrey Konovalov)](https://projectzero.google/2017/05/exploiting-linux-kernel-via-packet.html)
- [NVD: CVE-2017-7308](https://nvd.nist.gov/vuln/detail/CVE-2017-7308)
