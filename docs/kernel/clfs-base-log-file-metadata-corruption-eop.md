# CLFS base log file (.BLF) metadata corruption EoP (CVE-2022-37969)

> An out-of-bounds write in the Windows Common Log File System driver, reached by corrupting `.BLF` base-block metadata, that was exploited in the wild as a 0day to elevate from a standard user to SYSTEM.

## Mechanism

!!! note "The invariant that is broken"
    CLFS (`CLFS.sys`) parses a Base Log File (`.BLF`) whose base block contains
    self-describing metadata: a client-context offset array, symbol zones, and a
    sector-signature array. The driver **trusts offset/size fields inside the file
    without strict bounds validation**. CVE-2022-37969 stems from missing
    validation of the `SignaturesOffset` field: a crafted client-context offset
    array references a fake Client Context whose state forces a log reset. During
    the metadata flush the sector-signature array is written so that it overlaps
    and corrupts `SignaturesOffset`. The corrupted offset then defeats the
    `cbSymbolZone` sanity check during symbol allocation, yielding a controlled
    out-of-bounds write that corrupts a kernel container/context pointer. Because
    a low-privileged user can author the `.BLF`, this crosses the user→kernel
    boundary (CWE-787, out-of-bounds write).

## Walkthrough

This is a conceptual reproduction drawn from the public, patched advisory. No
exact offsets or turnkey exploit are given.

1. Author a malicious `.BLF` whose base-block metadata and client-context offset
   array point at a **fake Client Context**.
2. Open the BLF so CLFS rewrites the sector-signature array and corrupts
   `SignaturesOffset` to an abnormal value.
3. Trigger container operations so symbol allocation runs with the corrupted
   offset, **skipping the `cbSymbolZone` check**.
4. The invalid zone size drives an oversized/misplaced write that overwrites an
   adjacent container-context pointer.
5. Steer the corrupted pointer at attacker-controlled data so a later
   dereference (e.g. on handle close) yields a kernel write primitive.
6. Use the primitive for a data-only privilege escalation (see
   [EPROCESS token stealing](eprocess-token-stealing.md)).

??? example "Where the bug lives, conceptually"
    The bug is a classic *file-format-driven* corruption: the parser believes
    attacker-authored offset/size fields describe trusted on-disk structures.
    The fix adds stricter validation of those metadata fields.

## Detection

- Creation or opening of unusual `.BLF` files by low-privilege / non-system
  processes, especially from user-writable directories.
- AV/EDR signature hits such as `Win32.Exploit.CVE-2022-37969`.
- A standard-user process suddenly spawning children as SYSTEM (token anomaly).
- Bugchecks / crashes inside `CLFS.sys` correlated with BLF handling.
- Unexpected CLFS handle activity from non-administrative accounts.

## Mitigation

- **Apply the September 2022 Patch Tuesday update** (CVE-2022-37969 is in the
  CISA Known Exploited Vulnerabilities catalog — patching is mandatory).
- Restrict and monitor creation of `.BLF` files from untrusted user contexts.
- Run EDR in block mode with cloud-delivered protection enabled.
- Enforce least privilege so standard users cannot easily stage crafted log files.
- Keep kernel mitigations such as HVCI / VBS enabled where supported.

## References

- [Technical Analysis of Windows CLFS Zero-Day Vulnerability CVE-2022-37969 (Part 1) — Zscaler](https://www.zscaler.com/blogs/security-research/technical-analysis-windows-clfs-zero-day-vulnerability-cve-2022-37969-part)
