# AF_PACKET TPACKET_V2/V3 LPE (CVE-2020-14386)

> A `netoff` integer overflow in `tpacket_rcv()` lets a crafted packet ring write the virtio-net header past the ring frame, corrupting kernel heap memory for local root.

## Mechanism

!!! note "Root cause: a 16-bit offset that cannot hold a 32-bit reserve"
    When an `AF_PACKET` socket has a `TPACKET` ring, the receive path
    `tpacket_rcv()` computes where in the frame the MAC header and network data
    begin. `macoff`/`netoff` are the byte offsets within a ring frame at which the
    copied packet starts, and they incorporate `po->tp_reserve` — a user-supplied
    headroom set via `setsockopt(PACKET_RESERVE)`. `tp_reserve` is an
    `unsigned int`, but `netoff` was declared `unsigned short`.

    The missing invariant is "`netoff` must remain within the frame and within
    16 bits." A large `tp_reserve` makes the computed `netoff` exceed `USHRT_MAX`;
    storing it in the 16-bit field truncates it (wrap-around). The truncated, small
    `netoff` passes downstream size logic, but the actual copy of the (attacker-
    influenced) virtio-net header and packet bytes is then placed using values that
    no longer correspond to a safe in-frame location — an out-of-bounds write
    (CWE-787) into the kernel heap that yields local privilege escalation.

## Walkthrough

The flaw is in `tpacket_rcv()` in `net/packet/af_packet.c`. `netoff` shared the
`unsigned short` declaration with `macoff`/`hdrlen`, so the 32-bit reserve could
overflow it. Upstream commit `acf69c946233` (*"net/packet: fix overflow in
tpacket_rcv"*) widens `netoff` to `unsigned int` and adds an explicit bound check
before the header is written:

```c
-       unsigned short macoff, netoff, hdrlen;
+       unsigned short macoff, hdrlen;
+       unsigned int netoff;
        ...
+       if (netoff > USHRT_MAX) {
+               atomic_inc(&po->tp_drops);
+               goto drop_n_restore;
+       }
```

??? example "Why USHRT_MAX is the boundary"
    Even with `netoff` widened to 32 bits, the frame-relative offset is ultimately
    consumed where a 16-bit-sized value is expected (the `tp_net`/`tp_mac` frame
    descriptor fields and the `virtio_net_hdr_from_skb()` copy destination). Once
    `netoff` can exceed `USHRT_MAX`, the only safe option is to drop the packet,
    increment `tp_drops`, and restore — which is exactly what the patch does. The
    write that the original code would have performed via
    `virtio_net_hdr_from_skb()` is what lands out of bounds on a vulnerable kernel.

!!! warning "Triggering is remote-influenced but locally driven"
    The overflow is set up locally (`PACKET_RESERVE` + ring configuration), but the
    overflowing write is driven by *received* packets, so the corruption fires when
    traffic hits the socket. The flaw affects kernels 4.6 through 5.8 (fixed in
    5.9-rc4).

## Detection

- **KASAN**: a `BUG: KASAN: slab-out-of-bounds in tpacket_rcv` (or in
  `virtio_net_hdr_from_skb` reached from `tpacket_rcv`) with a write access is the
  definitive debug-kernel signature.
- **Syscall telemetry**: flag sockets created with `socket(AF_PACKET, …)` that set
  an unusually large `PACKET_RESERVE` value via `setsockopt`, followed by
  `PACKET_RX_RING` setup. Legitimate users keep `tp_reserve` small; values near or
  above `0xFFFF` are a strong indicator of an overflow attempt.
- **EDR/audit**: correlate `AF_PACKET` socket creation by a non-root, non-network
  daemon with subsequent privilege gain (e.g., a child process suddenly running as
  uid 0) — the pattern of [commit_creds](commit-creds.md)-style escalation
  following packet-socket activity.
- **Crash signature**: on production kernels the OOB write commonly manifests as
  SLUB list corruption or a GPF shortly after ring traffic begins.

## Mitigation

- **Upstream fix**: commit
  [`acf69c946233259ab4d64f8869d4037a198c7f06`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=acf69c946233259ab4d64f8869d4037a198c7f06)
  (in 5.9-rc4 and all stable backports). Patch the kernel.
- **Capability/namespace hardening**: creating an `AF_PACKET` socket requires
  `CAP_NET_RAW`. The real-world risk is unprivileged user namespaces granting that
  capability inside a userns — disable them where not needed via
  `sysctl kernel.unprivileged_userns_clone=0` (Debian/Ubuntu) or
  `user.max_user_namespaces=0`.
- **Attack-surface reduction**: block `AF_PACKET` with seccomp or systemd
  `RestrictAddressFamilies=` for services that do not need raw sockets.
- **Defense-in-depth**: `CONFIG_SLAB_FREELIST_HARDENED` and structured
  layout/redzone hardening reduce reliability of the heap overwrite.

## References

- [NVD: CVE-2020-14386](https://nvd.nist.gov/vuln/detail/CVE-2020-14386)
- [Upstream fix commit acf69c946233](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=acf69c946233259ab4d64f8869d4037a198c7f06)
