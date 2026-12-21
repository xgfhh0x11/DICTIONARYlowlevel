# BYOVD - Dell dbutil_2_3.sys LPE (CVE-2021-21551)

> Dell's firmware-update driver ships with no ACL on its IOCTL interface, letting any unprivileged user call `memmove` with fully attacker-controlled source, destination, and length arguments — yielding arbitrary kernel R/W and local privilege escalation to SYSTEM.

## Mechanism

!!! note
    A kernel driver that passes an IOCTL input buffer directly into `memmove(dst, src, len)` — without validating that either pointer lies within a safe kernel range — provides a write-what-where condition in ring 0. Because `dbutil_2_3.sys` sets no ACL on its device object, any user-mode process can open the device handle and invoke the IOCTL. Kernel memory can be read by supplying a kernel address as `src` and a user-space buffer as `dst`, and written by reversing the roles. Combined with standard EPROCESS walking to locate a privileged token, this is sufficient for SYSTEM-level LPE without any further vulnerability.

## Walkthrough

**Affected driver:** `dbutil_2_3.sys` v2.3 — Dell firmware-update component distributed with Dell SupportAssist and firmware updater packages. Shipped on hundreds of millions of Dell Windows devices since approximately 2009.

**CVE:** CVE-2021-21551 (CVSS 8.8; disclosed by SentinelLabs, reported to Dell 2020-12-01, patched via Dell DSA-2021-088).

**Device symbolic link:** `\\.\DBUtil_2_3`

**IOCTL codes:**

| Code | Operation |
|------|-----------|
| `0x9B0C1EC4` | Arbitrary kernel memory **read** |
| `0x9B0C1EC8` | Arbitrary kernel memory **write** |

**Input buffer layout (4-element QWORD array):**

```
[0]  filler             (e.g. 0x4141414141414141)
[1]  target address     (kernel dst for write / kernel src for read)
[2]  zero / reserved
[3]  data payload       (value to write) or receives read result
```

The driver validates that the buffer is at least 0x18 bytes, reads the address at offset 0x08 and the data at offset 0x18, then calls `memmove` without any range check on the pointers.

**Conceptual exploitation path:**

```
1. OpenFile("\\.\DBUtil_2_3")       // no ACL — succeeds as low-priv user
2. Read PsInitialSystemProcess       // via 0x9B0C1EC4 to get SYSTEM EPROCESS
3. Walk EPROCESS ActiveProcessLinks  // find own process EPROCESS
4. Read SYSTEM Token field           // from SYSTEM EPROCESS + token offset
5. Write SYSTEM Token into own       // via 0x9B0C1EC8 → overwrite token field
   process EPROCESS token field
6. Spawn cmd.exe → nt authority\system
```

The five CVE sub-issues also include direct I/O port access (IN/OUT instructions), which can be used to write directly to disk sectors, bypassing filesystem controls.

!!! warning
    SentinelLabs published a data-only variant that targets `_SEP_TOKEN_PRIVILEGES` bitmap fields (`Present` and `Enabled`) rather than the token pointer itself, making exploitation harder to detect via token-pointer monitoring.

## Detection

- **Driver hash blocklist:** LOLDrivers documents three SHA-256 hashes for known dbutil_2_3.sys variants:
  - `0296e2ce999e67c76352613a718e11516fe1b0efc3ffdb8918fc999dd76a73a5`
  - `87e38e7aeaaaa96efe1a74f59fca8371de93544b7af22862eb0e574cec49c7c3`
  - `ddbf5ecca5c8086afde1fb4f551e9e6400e94f4428fe7fb5559da5cffa654cc1`
  (Full list: [loldrivers.io](https://www.loldrivers.io/drivers/a4eabc75-edf6-4b74-9a24-6a26187adabf/))
- **Device open:** Alert on any `CreateFile` call targeting `\\.\DBUtil_2_3` from processes other than legitimate Dell update tooling.
- **ETW:** Driver load (`ImageLoad`) event for `dbutil_2_3.sys`; verify the loading process is a known Dell updater. The certificate was not revoked at initial disclosure, so signature validity alone is insufficient.
- **IOCTL monitoring:** Log `DeviceIoControl` calls with code `0x9B0C1EC4` / `0x9B0C1EC8`.
- **Token change detection:** EDR or kernel callbacks monitoring `_EPROCESS.Token` modifications (e.g., via `PsSetCreateProcessNotifyRoutine` combined with token comparison) can catch the privilege swap.
- **Sysmon / WDAC audit:** Sigma rules and Sysmon configs for the driver hash are published on LOLDrivers.

## Mitigation

- **Apply Dell DSA-2021-088:** Dell released a patched driver; the vulnerable version must be removed and replaced. Dell's advisory includes a removal tool.
- **Microsoft Vulnerable Driver Blocklist:** `dbutil_2_3.sys` hashes are included in the Microsoft recommended driver block list enforced by WDAC.
- **HVCI:** Prevents loading of drivers not meeting Hypervisor-Protected Code Integrity requirements and limits damage from kernel memory corruption primitives.
- **WDAC deny policy:** Block by certificate (Dell Inc. firmware signing cert for the affected version) or specific file hash.
- **Restrict Dell tooling:** If Dell SupportAssist / firmware updater is not needed, uninstall or block via application control policy.
- **Driver ACL hardening (development):** Always set a restrictive security descriptor on device objects; require `SeLoadDriverPrivilege` or an explicit ACL entry for any driver exposing kernel R/W.

## References

- [SentinelLabs – CVE-2021-21551: Hundreds of Millions of Dell Computers At Risk](https://www.sentinelone.com/labs/cve-2021-21551-hundreds-of-millions-of-dell-computers-at-risk-due-to-multiple-bios-driver-privilege-escalation-flaws/)
- [Connor McGarr – CVE-2021-21551 Dell dbutil_2_3.sys Kernel Exploit Writeup](https://connormcgarr.github.io/cve-2020-21551-sploit/)
- [Dell Security Advisory DSA-2021-088](https://www.dell.com/support/kbdoc/en-us/000186019/dsa-2021-088-dell-client-platform-security-update-for-dell-driver-insufficient-access-control-vulnerability)
- [LOLDrivers – dbutil_2_3.sys](https://www.loldrivers.io/drivers/a4eabc75-edf6-4b74-9a24-6a26187adabf/)
- [CrowdStrike – Detects Dell Driver Vulnerability CVE-2021-21551](https://www.crowdstrike.com/en-us/blog/crowdstrike-falcon-detects-dell-driver-vulnerability-cve-2021-21551/)
