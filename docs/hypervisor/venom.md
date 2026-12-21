# VENOM (QEMU Floppy Disk Controller DMA out-of-bounds write)

> A guest-to-host escape (CVE-2015-3456) in QEMU's emulated floppy disk controller (FDC) where a guest overflows the fixed 512-byte FIFO via FDC commands that fail to reset the FIFO position, writing out of bounds in the host process.

## Mechanism

!!! note
    QEMU emulates legacy devices (here the i8272-style **floppy disk controller**)
    inside the host user-space process. The FDC keeps a **fixed-size 512-byte FIFO
    buffer** plus a position counter `data_pos` that indexes the next byte. The
    isolation invariant is that every command handler must keep `data_pos` within
    `[0, FIFO_SIZE)` and reset it to 0 once a command's parameters are consumed, so
    guest writes to the FIFO I/O port (`FD_REG_FIFO`) can never index past the
    buffer. VENOM is a device-emulation memory-safety failure: two command handlers
    leave `data_pos` un-reset, so a guest that keeps writing FIFO bytes after issuing
    those commands drives `data_pos` past 512 and writes guest-controlled bytes into
    adjacent host heap memory — an out-of-VM write that crosses the guest→host
    boundary regardless of guest OS or privilege.

The bug lives in `fdctrl_write_data()`, the handler that ingests command bytes and
parameters written by the guest to the FDC FIFO port. Both x86 emulated machine
types (the controller is present in nearly every default config) are affected, and
the device is reachable even from an unprivileged guest user because the FIFO port
is a standard ISA I/O port.

## Walkthrough

Public reference: CrowdStrike's VENOM disclosure for CVE-2015-3456. Conceptual,
already-patched path (no weaponized host layout):

1. The guest drives the FDC through the FIFO data port. Normally each command's
   handler in `fdctrl_write_data()` resets `data_pos = 0` after consuming its
   parameter bytes, bounding writes inside the 512-byte FIFO.
2. Two handlers break that invariant:
   - **`FD_CMD_READ_ID`** arms a ~20 ms completion timer instead of immediately
     resetting `data_pos`; during that window the guest keeps writing FIFO bytes and
     `data_pos` advances past the buffer.
   - **`FD_CMD_DRIVE_SPECIFICATION_COMMAND`** — when the 5th parameter byte lacks its
     most-significant bit, neither the `if` nor `else-if` branch runs, so `data_pos`
     is never reset.
3. With `data_pos` past 512, each further FIFO write lands in host memory adjacent to
   the controller's `FDCtrl` structure — a controlled out-of-bounds write.
4. An attacker shapes the host heap so the overflow corrupts function pointers /
   allocator metadata in the QEMU process, yielding host control-flow hijack.

!!! warning
    Historical, patched issue documented for the bug class. This entry is conceptual
    and gives no exploit offsets or host heap layout.

??? example "Representative trigger shape (illustrative pseudocode)"
    ```c
    /* writes to the FDC FIFO data port (0x3f5) */
    outb(FD_REG_FIFO, FD_CMD_READ_ID);   /* arms timer, data_pos not reset */
    for (i = 0; i < OVERFLOW_LEN; i++)
        outb(FD_REG_FIFO, payload[i]);   /* data_pos walks past the 512-byte FIFO */
    ```

Expected observable: `qemu`/`qemu-kvm` process corruption or crash following anomalous
FDC FIFO activity from a guest; on a non-exploit attempt, a host-side abort.

## Detection

- Host side: QEMU process crashes/aborts correlated with floppy-controller FIFO
  activity; monitoring `FDCtrl.data_pos` against the FIFO size in instrumented builds.
- Guest-behavior side: a guest issuing `READ ID` / drive-specification sequences and
  then streaming bytes to the FDC FIFO is anomalous for any real floppy driver.

## Mitigation

- Apply the QEMU fix for CVE-2015-3456 (clamp `data_pos`/FIFO indexing in
  `fdctrl_write_data()` and reset position in the affected handlers).
- Remove the floppy controller from guests that do not need it (do not expose the
  emulated FDC), shrinking the legacy-device attack surface.
- Defense-in-depth: run the device-emulation process sandboxed / deprivileged (e.g.
  seccomp, SELinux/sVirt) so host-process corruption is not full host control.

## References

- CrowdStrike, "VENOM Vulnerability Details" (CVE-2015-3456): https://www.crowdstrike.com/blog/venom-vulnerability-details/
