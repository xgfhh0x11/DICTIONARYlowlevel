# sk_buff spray

> Send network packets of a chosen size to allocate attacker-controlled `sk_buff` data buffers in a matching kmalloc cache, used as a heap spray and — via `skb_shared_info.destructor_arg` — a control-flow / arbitrary-write primitive.

## Mechanism

When the kernel receives/queues a packet it allocates a data buffer for the socket buffer; the buffer size follows the packet length, so sending an N-byte packet places a controlled allocation in the matching `kmalloc` cache. The metadata `struct skb_shared_info` lives at the *tail* of that same buffer, pointed to by `sk_buff->head`.

!!! note
    Two uses follow. (1) **Spray:** choosing the packet size targets a cache (e.g. ~2800-byte UDP payloads land the data buffer in kmalloc-4k), and the packet bytes are the object contents. (2) **Hijack:** overwriting `skb_shared_info.destructor_arg` to point at a fake `struct ubuf_info` means that, on buffer cleanup, the kernel invokes `ubuf_info.callback` — an arbitrary-write/RIP primitive via a single gadget. The zero-copy path is what dereferences `destructor_arg`, gated by the `SKBTX_DEV_ZEROCOPY` flag in `skb_shared_info.tx_flags`.

## Walkthrough

```c
// Spray kmalloc-4k with controlled bytes by sending sized UDP packets.
char payload[2800];
memset(payload, 0x41, sizeof(payload));
for (int i = 0; i < 256; i++)
    sendto(udp_fd, payload, sizeof(payload), 0, (struct sockaddr*)&dst, sizeof(dst));
```

Control-flow path once a write primitive exists:

1. Groom a fake `struct ubuf_info` into kernel memory (e.g. `setxattr()`+`userfaultfd` so `copy_from_user` doesn't prematurely overwrite it).
2. Overwrite the freed/target skb's `skb_shared_info.destructor_arg` to point at the fake `ubuf_info`, with `SKBTX_DEV_ZEROCOPY` set in `tx_flags`.
3. On skb cleanup the kernel calls `ubuf_info.callback`, e.g. a gadget like `mov rdx,[rdi+8]; mov [rdx+rcx*8],rsi; ret` → arbitrary write.

Expected result: controlled kmalloc-4k fills for spray; on the hijack path, an attacker-chosen callback fires during skb teardown.

## Mitigation

Hardened usercopy and slab freelist hardening/randomization reduce overlay reliability; CFI/FineIBT blocks calling an arbitrary `ubuf_info.callback`; cache separation (`RANDOM_KMALLOC_CACHES`) hinders co-locating the spray with the victim.

## References

- [Four Bytes of Power: Exploiting CVE-2021-26708 in the Linux kernel (Alexander Popov)](https://a13xp0p0v.github.io/2021/02/09/CVE-2021-26708.html)
