# Paravirtualized device descriptor confusion (virtio used-ring metadata abuse)

> A class of virtio bugs where one side of the split-ring trusts ring metadata supplied by the other side without bounds-checking — a forged used-ring entry's `id` or `len` is used directly as an array index or copy length, yielding out-of-bounds memory corruption across the trust boundary.

## Mechanism

!!! note
    virtio uses a **split virtqueue**: a *descriptor table*, an *available ring*
    (driver -> device: which buffers are ready), and a *used ring* (device ->
    driver: which buffers were consumed and how many bytes were written). Each
    `struct vring_used_elem` carries two device-written fields: **`id`** (the head
    descriptor index of the completed chain) and **`len`** (bytes written).

    The security contract is that each side validates metadata the *other* side
    controls. The bug class arises when that validation is missing:

    - **`id` confusion:** a consumer reads `id` from the used ring and uses it
      directly to index a fixed-size per-descriptor info array (`info[id]`,
      `recv_events[id]`, ...) without checking `id < queue->num`. An out-of-range
      `id` becomes an **out-of-bounds array access** (read or write).
    - **`len` underflow:** code computes a payload size like
      `len - header_size`; if a forged `len` is smaller than the header, the unsigned
      subtraction **underflows** to a huge value, which then drives an oversized
      `memcpy` — an out-of-bounds **write**.

    The invariant broken is *ring-metadata is untrusted input across the
    paravirtual boundary*. Symmetrically, on the **host/QEMU** side the same hazard
    exists for *driver*-controlled descriptor-table/available-ring fields (lengths,
    indices, chained `next` pointers): an emulated device that trusts a guest-supplied
    descriptor length/index can be driven OOB — the device-emulation form of this
    confusion and a guest-to-host escape vector.

## Walkthrough

Public reference: RT-Thread advisory (RT-Thread/rt-thread#11326) documenting the
used-ring `id`/`len` validation gaps; OASIS virtio spec for the ring layout.
Conceptual reproduction (consumer-side, `id` confusion):

1. The malicious producer (a compromised backend, or in the host-side mirror a
   malicious guest driver) writes a `vring_used_elem` with `id` >= queue size.
2. The consumer dequeues it and does `info[id]` with no bound check:
   ```
   struct vring_used_elem e = used->ring[used_idx % qsz];
   handle(&dev->info[e.id]);     // e.id unchecked  -> OOB
   ```
3. The out-of-range index reads/writes past the fixed array, corrupting adjacent
   state.

`len` underflow variant (virtio-net style):
```
payload = e.len - VIRTIO_NET_HDR_SIZE;   // e.len < HDR_SIZE -> unsigned wrap
rt_memcpy(dst, src, payload);            // huge length -> OOB write
```

Expected observable: with a crafted used ring, the consumer crashes or its adjacent
data structures are corrupted — a "direct and reliable" cross-trust-boundary
corruption primitive.

!!! warning
    Test only against systems you control. The same pattern on the *host* side
    (QEMU/vhost emulated devices trusting guest descriptor lengths/indices) is a
    classic VM-escape surface — see the QEMU virtio CVEs in this KB
    ([virtio-net descriptor UAF](qemu-virtio-net-descriptor-use-after-free.md),
    [virtio DMA reentrancy double-free](qemu-virtio-dma-reentrancy-double-free.md)).

## Detection

- Code audit: every use of used-ring `id`/`len` (or descriptor-table length/index on
  the device side) must be bounds-checked before use as an index or copy size.
- Fuzz the ring metadata (out-of-range `id`, sub-header `len`) against the
  driver/device and watch for OOB faults (ASAN/KASAN).

## Mitigation

- Validate `id < queue_size` before indexing; reject or clamp.
- Use checked arithmetic for `len`-derived sizes; verify `len >= header_size` and
  `len <=` the actual descriptor capacity before any copy.
- Treat all ring metadata from the other side as hostile input; apply vendor fixes
  for the affected virtio drivers/devices.

## References

- RT-Thread advisory — "Malicious virtio backend can trigger guest-kernel memory
  corruption through unvalidated used-ring ids and lengths" (issue #11326).
  https://github.com/RT-Thread/rt-thread/issues/11326
- OASIS — "Virtual I/O Device (VIRTIO) Version 1.1" (split virtqueue, used ring,
  `vring_used_elem`). https://docs.oasis-open.org/virtio/virtio/v1.1/csprd01/virtio-v1.1-csprd01.html
