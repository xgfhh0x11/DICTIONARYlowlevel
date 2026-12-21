# AF_PACKET TPACKET_V3 ring heap OOB write (CVE-2017-7308)

> A signedness bug in `packet_set_ring()` lets a crafted `tp_sizeof_priv` bypass block-size validation, producing a controlled heap out-of-bounds write from a TPACKET_V3 ring.

## Mechanism

!!! note
    `packet_set_ring()` guards the V3 ring with a check meant to enforce
    `BLK_PLUS_PRIV(tp_sizeof_priv) <= tp_block_size`. The check casts the subtraction to a
    **signed** `int`. With `tp_sizeof_priv` having its high bit set (e.g. `0x80001000`),
    `BLK_PLUS_PRIV` makes `req->tp_block_size - BLK_PLUS_PRIV(...)` a large unsigned value
    (`0x7fffffd0`) whose `(int)` cast is **positive**, so the `<= 0` rejection never fires.
    The oversized private area then inflates the per-frame length used later, letting
    packet reception write past the ring block into an adjacent kernel object.

The vulnerable check (around `net/packet/af_packet.c`):

```c
if (po->tp_version >= TPACKET_V3 &&
    (int)(req->tp_block_size -
          BLK_PLUS_PRIV(req_u->req3.tp_sizeof_priv)) <= 0)
    goto out;                       /* bypassed when cast is positive */
```

In `init_prb_bdqc()`, `tp_sizeof_priv` is truncated into an `unsigned short`
`blk_sizeof_priv`, which inflates `max_frame_len` and the `nxt_offset` used in
`prb_open_block()`.

## Walkthrough

The exploit shapes the heap so a ring block (allocated by `alloc_pg_vec()` via
`__get_free_pages()`, e.g. `0x8000` bytes) lands next to a `packet_sock` object
(~1920 bytes, `kmalloc-2048`). Then incoming packets, stored by `tpacket_rcv()` /
`__packet_lookup_frame_in_block()`, pass their (inflated) size check yet write past the
block into the adjacent `packet_sock`:

```c
/* create the socket and request a malicious V3 ring */
int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
int v = TPACKET_V3;
setsockopt(s, SOL_PACKET, PACKET_VERSION, &v, sizeof(v));

struct tpacket_req3 req = {0};
req.tp_block_size = 0x8000;
req.tp_sizeof_priv = 0x80001000;    /* high bit set -> bypass */
req.tp_block_nr = ...;
setsockopt(s, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req));
/* then send crafted >=14-byte packets to drive the OOB write */
```

!!! warning
    The low 2 bits of `nxt_offset` are fixed at 2, constraining the write offset, and the
    minimum crafted packet is 14 bytes. The write content is driven by attacker-supplied
    packet bytes — a controlled heap OOB write, not just a corruption.

## Detection

Anomalous `PACKET_RX_RING` requests with high-bit `tp_sizeof_priv`, or AF_PACKET socket
creation from unprivileged/namespaced contexts, are detectable signals.

## Mitigation

- Creating `AF_PACKET` sockets requires `CAP_NET_RAW`; it is reachable by unprivileged
  users only when `CONFIG_USER_NS=y` and unprivileged user namespaces are permitted —
  disabling `kernel.unprivileged_userns_clone` removes that path.
- The original exploit defeated KASLR via a `dmesg` "Freeing SMP" leak (mitigated by
  `kernel.dmesg_restrict` / `kptr_restrict`) and disabled SMEP/SMAP by overwriting
  `retire_blk_timer->func` to call `native_write_cr4()` — a timer-callback abuse.
- Fixed upstream by correcting the validation; keep kernels patched.

## References

- [Exploiting the Linux kernel via packet sockets (Project Zero)](https://projectzero.google/2017/05/exploiting-linux-kernel-via-packet.html)
