# QEMU virtio-net descriptor use-after-free (num_buffers after unmap)

> CVE-2021-3748: in `virtio_net_receive_rcu()`, when a guest places an RX buffer in a non-direct (bounce-buffered) region, QEMU set the mergeable `num_buffers` header field *after* the `VirtQueueElement` iov had already been unmapped and its bounce buffer freed — a host-side use-after-free.

## Mechanism

!!! note
    For zero-copy receive, QEMU maps each guest RX descriptor into its address space
    with `address_space_map()` and writes the incoming packet directly into guest
    memory. When the descriptor's target is **not directly mappable** (an MMIO /
    non-RAM "non-direct access region"), the memory core cannot hand back a real RAM
    pointer, so it allocates a **bounce buffer**; on `address_space_unmap()` that
    bounce buffer is flushed back to the guest and then **freed**. The isolation
    invariant is: **the host must finish all writes to a mapped iov before it unmaps
    that iov.** With mergeable RX buffers, virtio-net writes a `virtio_net_hdr_mrg_rxbuf`
    whose `num_buffers` field is only known once all segments are consumed — but the
    receive loop unmapped the element (freeing the bounce buffer) and *then* wrote
    `num_buffers` into the now-freed buffer. A guest that deliberately points an RX
    descriptor at a non-direct region turns this into a **use-after-free on the host
    heap**, controllable from the guest and thus a guest→host corruption primitive.

## Walkthrough

Public, patched material from upstream commit `bedd7e93d01961fcb16a97ae45d93acf357e11f6`
(Jason Wang, *"virtio-net: fix use-after-free of sg"*). Conceptual path only:

1. Guest enables `VIRTIO_NET_F_MRG_RXBUF` (mergeable RX buffers) and posts an RX
   descriptor whose buffer address lies in a **non-direct access region** (so the
   memory core must bounce-buffer the access).
2. Host receives a packet; `virtio_net_receive_rcu()` fills segments, then unmaps the
   `VirtQueueElement` iov — which **frees the bounce buffer**.
3. The code then writes `mhdr.num_buffers` back through a pointer into that freed
   buffer → **use-after-free**.

Representative fix shape (from the cited commit): instead of unmapping/freeing each
element as it is filled, the elements and their lengths are **stashed and the frees
deferred** until after `num_buffers` is written:

```text
- virtqueue_fill(q->rx_vq, elem, total, i++);
- g_free(elem);
+ elems[i] = elem;          /* VirtQueueElement *elems[VIRTQUEUE_MAX_SIZE] */
+ lens[i]  = total;         /* size_t lens[VIRTQUEUE_MAX_SIZE]            */
  ...
+ /* write num_buffers first, THEN: */
+ for (j = 0; j < i; j++) { virtqueue_fill(...elems[j], lens[j]...); g_free(elems[j]); }
```

??? example "Observable effect on an unpatched build"
    Under ASan, RX into a non-direct descriptor with mergeable buffers yields a
    `heap-use-after-free WRITE` inside `virtio_net_receive_rcu` at the `num_buffers`
    store; on glibc it manifests as heap corruption / QEMU abort. Normal guest NIC
    drivers always place RX buffers in plain RAM, so the path is never hit benignly.

!!! warning
    Historical, fixed (CVE-2021-3748, fixed in QEMU 6.2.0). Documented at the level
    of the disclosed root cause only — no exploit offsets, heap grooming, or
    weaponized escape chain.

## Detection

- Host-side ASan `heap-use-after-free` in `virtio_net_receive_rcu` (hw/net/virtio-net.c),
  specifically the mergeable-header `num_buffers` write; or glibc heap-corruption
  aborts in QEMU's network RX path.
- Flag guest RX descriptors pointing at non-RAM / MMIO regions (bounce-buffer use on
  the receive path is anomalous).
- Network-RX descriptor fuzzing with non-direct buffer addresses reproduces the class.

## Mitigation

- Update to QEMU 6.2.0+ or a distro build with the CVE-2021-3748 backport
  (commit `bedd7e93…`).
- Run QEMU unprivileged with SELinux/sVirt sandboxing so a UAF in the QEMU process is
  contained.
- Where vhost-net / hardware offload is in use the emulated `virtio_net_receive_rcu`
  path may not be reached, reducing exposure; still patch.

## References

- [Red Hat Bugzilla 1998514 — CVE-2021-3748 virtio-net heap use-after-free in virtio_net_receive_rcu](https://bugzilla.redhat.com/show_bug.cgi?id=1998514)
- [Upstream fix commit bedd7e93d01961fcb16a97ae45d93acf357e11f6](https://gitlab.com/qemu-project/qemu/-/commit/bedd7e93d01961fcb16a97ae45d93acf357e11f6)
- [NVD — CVE-2021-3748](https://nvd.nist.gov/vuln/detail/CVE-2021-3748)
- Related: [paravirtualized device descriptor confusion](paravirtualized-device-descriptor-confusion.md), [address_space_map DMA reentrancy](qemu-address-space-map-dma-reentrancy-reentry-into-device.md)
