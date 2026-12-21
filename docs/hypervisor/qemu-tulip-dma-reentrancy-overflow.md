# QEMU tulip DMA-reentrancy overflow (CVE-2022-2962)

> A guest aims the emulated tulip NIC's DMA descriptors at the device's own MMIO, causing recursive re-entry and host stack exhaustion.

## Mechanism

!!! note "Why the boundary breaks"
    The tulip NIC model (`hw/net/tulip.c`) starts DMA in response to an MMIO
    write, then walks guest-chosen descriptor/buffer pointers via
    `tulip_desc_read()/tulip_desc_write()` and the copy helpers. The crossed
    invariant: *an emulated device's DMA must target RAM, not the device's own
    MMIO registers*. Because the addresses were not checked to exclude the tulip
    MMIO region, a descriptor pointing at that MMIO re-enters `tulip_write()`,
    which kicks DMA again, recursing until the host stack overflows. This is one
    of a family of QEMU DMA-reentrancy bugs (host DoS, potential RCE).

## Walkthrough

Conceptual, from the public issue and fix.

1. Guest programs the tulip rx/tx descriptor ring so a descriptor or buffer
   pointer references the tulip device MMIO.
2. Guest starts DMA via an MMIO write.
3. The DMA access lands back in the device's MMIO handler, which restarts DMA →
   unbounded recursion → host stack overflow.

## Detection

- **Host-side:** QEMU crash with deep/recursive stack during guest NIC activity;
  stack-overflow signal in the tulip DMA path.
- **Behavioral:** Guest descriptor rings whose pointers reference device MMIO
  ranges are anomalous.

## Mitigation

- **Patch:** Apply commit `36a894aeb64a2e02871016da1c37d4a4ca109182`
  ("net: tulip: Restrict DMA engine to memories"), which sets `MemTxAttrs`
  `{ .memory = true }` on the descriptor read/write paths to block re-entry into
  device MMIO. Part of the broader DMA-reentrancy hardening.
- **Hardening:** Keep QEMU current to pick up the generic DMA-reentrancy guard;
  avoid exposing the legacy tulip model to untrusted guests.

## References

- [GitLab issue #1171 — tulip DMA reentrancy](https://gitlab.com/qemu-project/qemu/-/issues/1171)
- [GitLab commit 36a894ae — Restrict DMA engine to memories](https://gitlab.com/qemu-project/qemu/-/commit/36a894aeb64a2e02871016da1c37d4a4ca109182)
