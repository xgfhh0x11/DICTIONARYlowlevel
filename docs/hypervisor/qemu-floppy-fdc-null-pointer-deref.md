# QEMU floppy FDC NULL pointer deref (CVE-2021-20196)

> A privileged guest can select an uninitialized floppy drive and drive the FDC emulator into a NULL pointer dereference, crashing the host QEMU process (guest-to-host DoS).

## Mechanism

!!! note "Bug class: unchecked device-backing pointer on a guest-selectable index"
    QEMU's floppy disk controller (FDC) keeps an array of drive structures. Each
    drive may or may not have a host-side block backend (`BlockBackend *blk`)
    attached, depending on the VM configuration. The **invariant the emulator
    must hold** is: *every code path that dereferences the currently selected
    drive's `blk` must first confirm that a block device is actually attached.*

    The Digital Output Register (DOR) lets the guest choose which drive is
    "current" via an `ioport` write (`FD_REG_DOR` -> `fdctrl_write_dor()`). The
    low bits of the written value (`value & FD_DOR_SELMASK`) directly index the
    drive array and set the active drive. A guest can therefore select a drive
    slot that was *never* initialized with a backend. When a subsequent
    read/write `ioport` command (`fdctrl_read_data()` / `fdctrl_write_data()`)
    runs, it reaches into `cur_drv->blk` and the emulator dereferences a NULL
    pointer.

    The security boundary is crossed because **the guest fully controls the
    selector** (an architecturally legitimate I/O port write), yet the host code
    trusted that the selected drive was backed. The result is a host-side
    crash from a guest-issued, well-formed operation — no memory corruption, but
    a clean availability break across the virtualization boundary.

## Walkthrough

High-level, conceptual reproduction drawn from the public advisory and the
upstream "check drive block device before usage" patch.

1. The guest issues an `ioport` write to the FDC Digital Output Register,
   choosing a drive index whose slot has no `blk` backend attached.

??? example "Conceptual selection + trigger (logical fragments, not an exploit)"
    ```text
    # Guest side (conceptual): point the DOR selector at an un-backed drive,
    # then issue a data-phase read/write that touches the drive backend.
    outb(FDC_DOR_PORT,  <value selecting an un-initialized drive slot>)
    inb (FDC_DATA_PORT)        # data-phase read -> fdctrl_read_data()
    ```

2. Inside QEMU, `fdctrl_write_dor()` updates the current-drive pointer purely
   from the guest-supplied selector bits.

3. The data-phase handler then follows `cur_drv->blk` into block-layer code
   while `blk == NULL`, dereferencing NULL and aborting the QEMU process.

!!! warning "Why a guest reaches this at all"
    The path uses only standard, documented FDC I/O ports. Any guest context
    able to perform port I/O to the emulated FDC (typically privileged in the
    guest) can reach it; no exotic state machine setup is required.

The fix adds defensive guards so an un-backed drive is never treated as active:

```c
/* Conceptual shape of the upstream fix (paraphrased) */
/* fdctrl_write_dor(): only switch current drive if it has a backend */
if (fdctrl->drives[value & FD_DOR_SELMASK].blk != NULL) {
    /* update selected drive */
}

/* fdctrl_read_data()/fdctrl_write_data(): bail out early if !cur_drv->blk */
if (!cur_drv->blk) {
    return;   /* refuse the data phase instead of dereferencing NULL */
}
```

## Detection

!!! note "Host and telemetry signals"
    - **Process crash:** QEMU terminates with SIGSEGV; check host logs
      (`journalctl`, `/var/log/libvirt/qemu/<domain>.log`, `dmesg`) for a
      segfault in the QEMU binary correlated with a single guest.
    - **ASAN/debug build signature:** a NULL (address `0x0` / small offset)
      read or write inside the FDC data path
      (`fdctrl_read_data` / `fdctrl_write_data` -> block backend access).
    - **Anomaly:** a guest performing FDC `ioport` activity (DOR writes followed
      by data reads) on a VM with **no floppy media / no floppy backend**
      configured is suspicious — legitimate guests rarely poke an empty FDC.
    - **Fleet pattern:** repeated, short-lived QEMU restarts attributable to one
      tenant point to a guest-triggered DoS rather than host instability.

## Mitigation

!!! note "Remediation"
    - **Patch:** upgrade to a QEMU build containing the "fdc: check drive block
      device before usage (CVE-2021-20196)" fix, or a distro package shipping
      it (e.g. the Red Hat / Ubuntu / SUSE backports).
    - **Reduce attack surface:** do not attach a floppy controller to guests
      that do not need one (`-nodefaults` and omit `-device floppy`/`fdc`); a
      device that is not present cannot be poked.
    - **Defense in depth:** run QEMU with reduced privileges and confinement
      (dedicated UID, seccomp via `-sandbox on`, SELinux/AppArmor `svirt`
      profiles) so a crash stays contained and is easy to attribute.
    - **Availability hardening:** supervise QEMU/libvirt so a crashed instance
      is restarted and alerted on, limiting the impact of a DoS attempt.

## References

- [Red Hat Bugzilla 1919210 (CVE-2021-20196)](https://bugzilla.redhat.com/show_bug.cgi?id=1919210)
- [Upstream patch: "fdc: check drive block device before usage (CVE-2021-20196)"](https://lists.nongnu.org/archive/html/qemu-devel/2021-01/msg05986.html)
- [Launchpad bug #1912780 — Null pointer failure in fdctrl_read()](https://bugs.launchpad.net/qemu/+bug/1912780)
- [Ubuntu CVE-2021-20196](https://ubuntu.com/security/CVE-2021-20196)
- [Related primitive: null-pointer-dereference](../primitive/null-pointer-dereference.md)
- [Related: QEMU MemoryRegionOps NULL deref MMIO (CVE-2020-15469)](qemu-memoryregionops-null-deref-mmio.md)
