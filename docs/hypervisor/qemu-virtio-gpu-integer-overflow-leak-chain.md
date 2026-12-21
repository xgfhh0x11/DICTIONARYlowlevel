# QEMU virtio-gpu integer overflow leak chain (virtio-gpu + VNC + SLIRP)

> An integer overflow in virtio-gpu's image-size math under-allocates a host surface while leaving the original (huge) dimensions for bounds checks, and the disclosure half of the chain reads host heap back to the guest by driving QEMU's own VNC server over a SLIRP loopback connection (10.0.2.2:5900).

## Mechanism

!!! note
    virtio-gpu allocates a host-side backing surface sized from guest-supplied
    `width`, `height` and pixel format. The size is computed by `calc_image_hostmem()`,
    which derives a `stride` from `width * bpp` and returns `height * stride`. The
    isolation invariant is: **every guest-supplied dimension must be range-checked so
    the allocation is at least as large as every later access that uses those same
    dimensions.** The bug breaks it: with a guest `width` near `0x40000000` and 32-bit
    pixels the `width * bpp` (and the rounded stride) **overflows 32 bits**, so the
    allocation collapses to a few hundred bytes — yet the *un-truncated* width is still
    stored in `res->width` and used for subsequent transfer/scanout bounds. Later 2D
    transfers (`transfer_to_host_2d`) then write guest bytes far past the tiny host
    buffer: a guest-controlled host-heap **out-of-bounds write**. The matching read /
    leak primitive reuses QEMU's **VNC server reached over SLIRP loopback**: the guest
    opens a TCP socket through its emulated NIC to `10.0.2.2:5900` (QEMU's own VNC
    port) and sends a `FramebufferUpdateRequest`; QEMU serializes the active scanout
    surface — raw QEMU heap bytes — back to the guest as "pixels." Combining the
    over-allocated/over-read surface with the VNC readback gives an ASLR-defeating
    heap **info-leak** that pairs with the OOB write to form a guest→host escape chain.

## Walkthrough

Public source: Calif.io, *"MAD Bugs: QEMU and UTM Escape"* (ZDI-CAN-27578; fixed in
QEMU 11.0.0). Conceptual path, illustrative fragment only:

1. The overflowing size routine, as published:

   ```c
   static uint32_t calc_image_hostmem(pixman_format_code_t pformat,
                                      uint32_t width, uint32_t height) {
       int bpp    = PIXMAN_FORMAT_BPP(pformat);
       int stride = ((width * bpp + 0x1f) >> 5) * sizeof(uint32_t);
       return height * stride;   /* overflows for large width */
   }
   ```

2. Guest creates a 2D resource with `width = 0x40000001`, `bpp = 32`; the stride wraps
   and only a tiny buffer is allocated, while `res->width` keeps the large value.
3. **OOB write:** a `transfer_to_host_2d` (or resource-flush/attach path) copies
   guest-controlled bytes using the large dimensions, writing past the under-sized
   host allocation.
4. **OOB read / leak:** from inside the guest, open a TCP connection over SLIRP to
   `10.0.2.2:5900`, send a `FramebufferUpdateRequest`, and receive `width*height*4`
   raw heap bytes — the VNC server hands back QEMU heap contents "as if it were a
   screensaver," defeating ASLR.
5. With the leak and the write, the surface/`pixman_implementation_t`-style indirect
   pointers are corrupted toward control flow (the public writeup demonstrates this on
   macOS arm64 / UTM emulation mode).

??? example "Observable effect"
    On an unpatched build the OOB write produces a virtio-gpu host-heap corruption
    (ASan OOB-write in the transfer path); the VNC-over-SLIRP read returns non-display
    heap data to the guest. Benign guests never request `0x40000001`-wide resources nor
    connect to their host's VNC port from inside the guest.

!!! warning
    Disclosed, fixed chain (ZDI-CAN-27578, QEMU 11.0.0). Shown at the level of the
    public writeup — the under-allocation root cause and the leak primitive — without
    reproducing the full weaponized macOS payload or heap-grooming recipe.

## Detection

- Host-side ASan/crash in virtio-gpu 2D transfer paths after a resource is created
  with an extreme `width`/`height`; mismatch between `res->width` and backing
  allocation size.
- **Network anomaly:** a guest opening a TCP connection to `10.0.2.2` (the SLIRP
  gateway) port `5900` — i.e. the guest reaching the host's own VNC server — is a
  strong indicator of this leak technique.
- Fuzzing virtio-gpu resource-create/transfer commands with boundary dimensions
  surfaces the integer overflow.

## Mitigation

- Update to QEMU 11.0.0+ (or a vendor build carrying the ZDI-CAN-27578 fix that
  validates dimensions against the actual allocation).
- Do not bind QEMU's VNC server to addresses reachable from the guest; avoid exposing
  VNC over user-mode SLIRP, and firewall `10.0.2.2:5900` from the guest. Prefer a
  unix-socket or localhost-only VNC not routed back through the emulated NIC.
- Disable virtio-gpu / 3D where the guest does not need a display; run QEMU
  unprivileged with sandboxing so heap corruption is contained.

## References

- [Calif.io — MAD Bugs: QEMU and UTM Escape](https://blog.calif.io/p/mad-bugs-qemu-and-utm-escape)
- Related: [3D Red Pill: virtio-gpu / virglrenderer heap overflow](3d-red-pill-virtio-gpu-virglrenderer-heap-overflow-guest-to.md), [SLIRP guest-to-host escape chain](qemu-slirp-guest-to-host-escape-chain.md), [virtio DMA reentrancy double-free](qemu-virtio-dma-reentrancy-double-free.md)
