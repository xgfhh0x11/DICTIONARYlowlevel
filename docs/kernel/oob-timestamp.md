# oob_timestamp (CVE-2020-3837)

> A header-size miscalculation in `IOAccelCommandQueue2::processSegmentKernelCommand()` writes up to 8 bytes of timestamp data off the end of a pageable shared-memory region, which Brandon Azad turned into full iOS/macOS kernel read/write.

## Mechanism

!!! note "Why an 8-byte timestamp write becomes kernel R/W"
    The AGX GPU pipeline lets userspace submit *kernel commands* through an
    `IOAccelCommandQueue2` (reached via `IOAccelSharedUserClient2`). Commands are
    parsed out of a shared-memory segment that both userspace and the kernel map,
    so the command bytes are attacker-controlled.

    Each `IOAccelKernelCommand` begins with an 8-byte header (a command *type*
    field plus a *size* field), followed by type-specific data. When
    `processSegmentKernelCommand()` validates that the segment holds enough bytes
    for a given command, the size check **excludes the 8-byte header**. The parser
    therefore accepts a command that runs up to 8 bytes past the real end of the
    buffer.

    Most command types only *read* the over-read region, which is merely an info
    leak. But command type 2, `kIOAccelKernelCommandCollectTimeStamp`, *writes* a
    timestamp into that region. Because the segment is the last live allocation on
    its page, the write spills the first 1–8 bytes of the **following page** with
    a timestamp value.

    Critically, the segment is a large, pageable, shared allocation taken from the
    general `kernel_map` (used for big / pageable / shared allocations), **not**
    from the `zone_map`. So the overflow does not land on a zone object; it lands
    on whatever multi-page allocation the attacker has groomed to sit next on the
    `kernel_map`. The exploit grooms an `ipc_kmsg` there and corrupts its size
    field, transforming a near-uncontrolled 8-byte timestamp write into a powerful
    heap-shaping primitive: an oversized message that, when received, frees a far
    larger region than it owns.

## Walkthrough

The public PoC and exploit are Brandon Azad's (Project Zero); the steps below
follow that writeup.

1. **Open the GPU user clients.** From userspace, open `IOAccelSharedUserClient2`
   and create an `IOAccelCommandQueue2`. Map the command segment shared memory so
   you can author raw `IOAccelKernelCommand` bytes.

2. **Craft an out-of-bounds timestamp command.** Place a
   `kIOAccelKernelCommandCollectTimeStamp` (type 2) command so that, given the
   header-excluding length check, its timestamp store lands 1–8 bytes past the end
   of the segment's final page.

3. **Groom an `ipc_kmsg` after the segment.** Shape the `kernel_map` so the page
   that follows the segment is the start of an `ipc_kmsg`. The timestamp write
   corrupts the `ipc_kmsg` size field; the corrupted size is bounded by the
   timestamp value's range (roughly `0x0003ffa9`–`0x0400a8ff`).

4. **Free an oversized region.** Receiving the message with the inflated size
   frees memory well beyond the real `ipc_kmsg`. An 80 MB `kmem_alloc()` spray
   (without `KMA_ATOMIC`) ensures the freed range covers attacker-owned pages and
   avoids panicking on atomic-entry splits or freeing unmapped holes.

5. **Reclaim with controlled data and forge a port.** Re-spray (e.g. out-of-line
   ports arrays / IOSurface-backed data) into the freed region so a **fake
   `ipc_port`** is built inside memory the attacker also maps. Receiving the
   message hands userspace a Mach send right to that fake port.

6. **Bootstrap kernel R/W.** Manipulate the fake port's fields to read/write
   kernel memory, locate `kernel_map` and `ipc_space_kernel`, and assemble a fake
   kernel task port. Install it (e.g. as a host special port) for stable
   arbitrary kernel read/write — see
   [kernel-task-port](kernel-task-port.md) and
   [mach-port-use-after-free](mach-port-use-after-free.md).

??? example "Why the timestamp value matters"
    The attacker cannot write an arbitrary value — only a *timestamp*. The
    exploit relies on the fact that the timestamp falls within a known numeric
    window, so the corrupted `ipc_kmsg` size is large but bounded. The grooming
    (the 80 MB spray) is sized so that any value in that window frees only memory
    the exploit already controls, keeping the kernel from touching invalid pages.

## Mitigation

- Apple fixed CVE-2020-3837 by including the 8-byte header in the size check in
  `processSegmentKernelCommand()`, so over-length commands are rejected.
- Patched in the iOS 13.3.1 / macOS 10.15.3 era updates; update past those.
- Later mitigations (zone isolation, `kalloc_type`, PAC on iOS) raise the cost of
  the fake-port and reclaim stages but do not address the original bounds bug.

## References

- [iOS/macOS – Out-of-Bounds Timestamp Write in IOAccelCommandQueue2::processSegmentKernelCommand() (Exploit-DB 48035)](https://www.exploit-db.com/exploits/48035)
- [A survey of recent iOS kernel exploits (Project Zero)](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [oob_timestamp source (mirror)](https://github.com/singi/oob_timestamp)
