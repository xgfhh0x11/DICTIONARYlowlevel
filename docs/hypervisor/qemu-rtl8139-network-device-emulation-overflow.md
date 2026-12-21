# QEMU RTL8139 network device emulation overflow

> A QEMU device-emulation flaw (CVE-2015-5165) where the RTL8139 C+ offload path miscalculates IP packet length and leaks ~64 KB of uninitialised host-process heap to the guest — the info-leak half of a guest-to-host escape.

## Mechanism

!!! note
    QEMU emulates the Realtek **RTL8139** NIC inside the host user-space process.
    Its "C+" mode performs TCP/IP **transmit offload** (segmentation, checksums) by
    parsing the guest-supplied packet headers in `hw/net/rtl8139.c`. The isolation
    invariant is that the emulator must derive packet/payload lengths only from
    *validated* header fields, so the amount of host-process memory it reads and
    forwards is bounded by the bytes the guest actually placed in the packet.
    CVE-2015-5165 breaks that invariant: `rtl8139_cplus_transmit_one()` computes
    `ip_data_len = be16_to_cpu(ip->ip_len) - hlen` **without checking
    `ip->ip_len >= hlen`**. Because `ip_data_len` is an unsigned short, a forged
    packet with `ip->ip_len = hlen - 1` wraps the subtraction to ~0xFFFF, so the
    emulator copies far more than the packet contains — reading **uninitialised QEMU
    heap** and shipping it back to the guest (and onto the wire). That is an
    out-of-VM read crossing the host→guest boundary: the guest learns host-process
    memory it must never see.

This is purely an information-disclosure primitive, but it is the load-bearing first
stage of a full escape: leaked heap contents defeat ASLR in the QEMU process, after
which a separate write primitive (e.g. the PCNET overflow CVE-2015-7504) can be aimed
precisely. See `qemu-slirp-guest-to-host-escape-chain.md` for the chaining pattern.

## Walkthrough

Public reference: the Phrack 70 "VM escape — QEMU Case Study" (Talbi & Fariello).
Conceptual, already-patched path — no weaponised host layout:

1. The guest programs the RTL8139 into **C+ mode** and posts a transmit descriptor
   for a crafted Ethernet/IP frame whose IP header sets `ip->ip_len = hlen - 1`.
2. In `rtl8139_cplus_transmit_one()`, `ip_data_len = ip->ip_len - hlen` underflows to
   roughly `0xFFFF`, so the offload path treats ~64 KB as payload.
3. The emulator reads that much from the host heap region following the packet and
   transmits it. The paper reports the leak arrives as **~43 fragmented packets**
   (~64 KB total) returned to the guest.
4. The guest scans the leak for recognisable host pointers. The paper notes the dump
   contains 80-byte `ObjectProperty` chunks whose `ObjectPropertyAccessor *get/*set/
   *resolve/*release` function pointers have fixed page offsets — recovering the QEMU
   **.text base** (and PLT entries for `system`, `execv`, etc.). The recurring value
   `PHY_MEM + 0x78` reveals where **guest physical memory** is mapped in QEMU's VA.

!!! warning
    Historical, patched issue documented for the bug class. This entry is conceptual;
    it gives no exploit offsets or host heap layout beyond what the public Phrack
    paper already published.

??? example "Representative trigger shape (illustrative pseudocode)"
    ```c
    /* guest builds a C+ Tx descriptor for a forged IP frame */
    ip->ip_hl  = 5;                 /* hlen = 20 */
    ip->ip_len = htons(20 - 1);     /* underflows ip_data_len in the emulator */
    rtl8139_post_cplus_tx(desc, frame);
    /* host returns ~64 KB of uninitialised heap as fragmented packets */
    ```

Expected observable: the guest receives far more bytes back than it sent, containing
non-zero host pointers; on a patched host the transmit is rejected/zero-length.

## Detection

- Host side: instrumented QEMU/ASAN builds flag the over-read in
  `rtl8139_cplus_transmit_one()`; outbound frames whose length exceeds the descriptor
  payload are anomalous.
- Guest-behaviour side: a guest driving RTL8139 C+ offload with IP frames where
  `ip_len < ip_hl*4` is not something a real TCP/IP stack emits.

## Mitigation

- Apply the QEMU/Xen fix for CVE-2015-5165 (XSA-140): validate `ip_len >= hlen`
  before computing `ip_data_len` in the C+ offload path.
- Prefer a non-emulated NIC backend (vhost/virtio, `tap`) or disable RTL8139 C+
  offload for guests that do not need legacy device emulation.
- Defense-in-depth: run the device-emulation process sandboxed/deprivileged (seccomp,
  SELinux/sVirt) so an info leak cannot be trivially upgraded to host control.

## References

- Mehdi Talbi & Paul Fariello, "VM escape — QEMU Case Study", Phrack 70: https://phrack.org/issues/70/5
- Xen Security Advisory XSA-140 (CVE-2015-5165): https://ipads.se.sjtu.edu.cn/xsa/XSA-140.html
