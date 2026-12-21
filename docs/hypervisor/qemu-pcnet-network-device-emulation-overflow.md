# QEMU PCNET network device emulation overflow

> A heap buffer overflow (CVE-2015-7504) in QEMU's AMD PC-Net II (`pcnet`) emulation where a received frame in loopback mode with ADDFCS appends a CRC past the fixed 4096-byte `buffer`, corrupting an adjacent `qemu_irq` pointer in the host.

## Mechanism

!!! note
    QEMU's `pcnet` NIC model holds received-frame bytes in a fixed
    `uint8_t buffer[4096]` inside `PCNetState`. The isolation invariant is that
    `pcnet_receive()` must never write more than 4096 bytes into that buffer. The bug
    is in **loopback test mode** combined with the **ADDFCS** transmit-descriptor flag:
    when ADDFCS is set, the model appends a 4-byte Ethernet FCS/CRC to the frame
    (`src[size+0..3] = ...; size += 4;`) *without* re-checking the size against the
    buffer. A guest that drives a full 4096-byte loopback frame makes the CRC append
    write at indices 4096..4099 — out of bounds, directly over the field that follows
    `buffer` in the struct, the `qemu_irq irq` pointer.

This crosses the guest→host boundary because `PCNetState` lives in the QEMU host
process. The overflow overwrites a host function/IRQ pointer with guest-controlled
bytes; when QEMU later raises the device IRQ (`qemu_set_irq()` dereferences the
corrupted `IRQState` and calls its handler), control flow can be redirected — host
code execution with QEMU privileges. A guest needs `CAP_SYS_RAWIO` to program the
controller into loopback. (The Phrack QEMU case study weaponizes exactly this struct
adjacency.)

## Walkthrough

Public, already-patched material: the Phrack 70 "VM escape — QEMU Case Study" and the
Red Hat/Debian advisories. Conceptual reproduction path only:

1. From the guest, program the pcnet controller into **loopback test mode** and enable
   **ADDFCS** on the transmit descriptor.
2. Transmit a frame sized so that, in loopback, `pcnet_receive()` copies ~4096 bytes
   into `buffer`.
3. The ADDFCS path appends 4 CRC bytes after `size`, writing past `buffer[4096]` into
   the adjacent `irq` pointer field.
4. By choosing the frame so its computed CRC equals a chosen value, the attacker
   writes a controlled pointer over `irq`; the next `qemu_set_irq()` dereferences it.

!!! warning
    Historical, patched issue (CVE-2015-7504). Conceptual only — no host heap layout,
    gadget addresses, or full escape chain are provided here.

??? example "Vulnerable shape (illustrative, from the public write-up)"
    ```c
    /* hw/net/pcnet.c, pcnet_receive() — ADDFCS append past buffer[4096] */
    if (!s->looptest) { memcpy(src, buf, size); }
    /* ... */
    src[size]   = crc[0]; src[size+1] = crc[1];
    src[size+2] = crc[2]; src[size+3] = crc[3];   /* size may already == 4096 */
    size += 4;                                     /* OOB over adjacent irq ptr */
    ```

Expected observable: QEMU crash/corruption following loopback-mode pcnet activity from
a guest; on a non-exploit attempt, a host-side abort.

## Detection

- Host side: QEMU `qemu`/`qemu-kvm` crash correlated with pcnet loopback activity;
  ASan flags a heap-buffer-overflow write in `pcnet_receive`.
- Behavioral: a guest enabling pcnet loopback test mode + ADDFCS and pushing
  max-size frames is anomalous for any real driver.
- Related sibling CVE-2015-7512 covers the non-loopback large-MTU overflow variant.

## Mitigation

- Apply the QEMU fix for CVE-2015-7504 (bound the receive size — including the
  appended FCS — against `sizeof(buffer)` in `pcnet_receive()`).
- Prefer a modern NIC model (virtio-net / e1000e) and remove the legacy pcnet device
  from guests that do not need it.
- Defense-in-depth: run QEMU sandboxed/deprivileged (seccomp, SELinux/sVirt) so a
  host-process overflow is not full host control.

## References

- Talbi & Fariello, "VM escape — QEMU Case Study", Phrack 70:5: https://phrack.org/issues/70/5
- Red Hat Bugzilla (CVE-2015-7504, pcnet heap overflow / XSA-162): https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2015-7504
