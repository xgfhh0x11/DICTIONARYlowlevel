# S3 boot-script tampering

> The UEFI S3 Resume Boot Script — a table of opcodes the firmware replays on
> wake from S3 — is often left in unprotected memory, so a ring-0 attacker can
> rewrite it to run code, unlock flash, or open SMRAM during the partially
> unlocked resume path.

## Mechanism

!!! note "Replaying an attacker-writable opcode table before locks are re-set"
    On suspend-to-RAM (S3), firmware saves a *Boot Script*: a serialized list of
    I/O, PCI, MMIO, and dispatch opcodes that reprograms the platform on resume
    (it is faster than a full re-init). On many systems this table — and the
    pointer used to locate it — sits in normal ACPI/reserved memory that ring-0
    software can write.

    Crucially, during early S3 resume many platform locks (BIOS write protect,
    SMRAM lock, SMRR) are **not yet applied**. An attacker who, from the OS,
    edits the boot script can:

    - insert a `DISPATCH` opcode pointing at attacker code, or retarget an
      existing dispatch opcode, gaining code execution in the boot-script
      interpreter's context; or
    - alter the data the firmware uses to locate the script.

    Forcing an S3 suspend/resume then executes the tampered script while the
    platform is still unlocked. The broken invariant: *"the resume path replays
    only firmware-authored, integrity-protected steps."* Consequences include
    SMRAM read/write, SPI flash reflash, and Secure Boot bypass.

Disclosed by Wojtczuk & Kallenberg (CCC 2014) and Cr4sh; tracked as VU#976132.
Checked by CHIPSEC `common.uefi.s3bootscript`.

## Walkthrough

```bash
# Detection: CHIPSEC checks whether the S3 boot script is protected.
sudo python chipsec_main.py -m common.uefi.s3bootscript
# A FAIL/WARNING indicates the boot script table sits in unprotected memory.
```

Conceptual tamper path (per the public research):

```text
1. From ring 0, locate the S3 Boot Script table in ACPI/reserved memory.
2. Insert or retarget a DISPATCH opcode to point at attacker-controlled code.
3. Trigger S3 suspend, then resume.
4. The interpreter executes the injected opcode while flash/SMRAM/SMRR locks
   are not yet set -> code exec, flash reflash, or SMRAM access.
```

Expected result on a vulnerable platform: code execution during resume with the
ability to defeat downstream locks; on a protected platform the script lives in
locked/SMM memory and cannot be edited.

## Detection

- CHIPSEC `common.uefi.s3bootscript` (above).
- Boot-script integrity measurement; alert on unexpected DISPATCH opcodes.

## Mitigation

- Firmware should store the boot script in SMRAM/locked memory and/or
  integrity-protect it; apply vendor updates.
- Apply all platform locks as early as possible (see
  [SPI flash BIOS write-protection misconfig](spi-flash-bios-write-protection-misconfig.md),
  [SMRAM not locked](smram-not-locked.md), [SMRR misconfiguration](smrr-misconfiguration.md)).

## References

- [Attacking UEFI Boot Script — Wojtczuk (Bromium) whitepaper](https://fahrplan.events.ccc.de/congress/2014/Fahrplan/system/attachments/2566/original/venamis_whitepaper.pdf)
- [Exploiting UEFI boot script table vulnerability — Cr4sh](http://blog.cr4.sh/2015/02/exploiting-uefi-boot-script-table.html)
- [chipsec common.uefi.s3bootscript module documentation](https://chipsec.github.io/modules/chipsec.modules.common.uefi.s3bootscript.html)
- [VU#976132 — CERT/CC](https://www.kb.cert.org/vuls/id/976132)
