# BYOVD - MSI Center RTCore64 (CVE-2022-22077)

> RTCore64.sys, the shared kernel driver underlying MSI Afterburner, MSI Center, and Dragon Center, exposes arbitrary kernel memory R/W IOCTLs to any authenticated user; the CVE-2022-22077 mapping to this driver class is asserted in community research but has not been confirmed in an official vendor advisory.

## Mechanism

!!! note
    `RTCore64.sys` is distributed not only with MSI Afterburner but also with MSI Center and Dragon Center — MSI's system-management and hardware-monitoring suites. All three products share the same kernel driver, which registers an IOCTL dispatch that allows unprivileged callers to read and write arbitrary kernel virtual addresses and physical memory regions. Because the device object carries no restrictive ACL in affected versions, any local authenticated user can obtain a handle and issue these operations directly. The signed certificate means Windows Driver Signature Enforcement does not block the load, and BYOVD attackers can drop a known-vulnerable version even if a patched one is already installed.

!!! warning
    The CVE identifier CVE-2022-22077 appears in community PoC repositories (e.g., `grisuno/CVE-2022-22077`) attributed to the RTCore64.sys driver in MSI Center. However, NVD records CVE-2022-22077 as a Qualcomm Snapdragon use-after-free (CWE-416, CVSS 7.8). No official MSI or MSRC advisory has been confirmed linking this CVE number to RTCore64.sys. The underlying driver vulnerability is real and well-documented; the CVE association is **unconfirmed**. See [byovd-rtcore64-sys-arbitrary-kernel-r-w](byovd-rtcore64-sys-arbitrary-kernel-r-w.md) for the confirmed CVE-2019-16098 documentation of the same driver class.

## Walkthrough

**Affected driver:** `RTCore64.sys` as distributed with:
- MSI Afterburner (confirmed CVE-2019-16098)
- MSI Center (community-attributed CVE-2022-22077 — unconfirmed)
- Dragon Center (same shared driver component)

**Device symbolic link:** `\\.\RTCore64`

**IOCTL codes (from public research on the RTCore64 driver class):**

| Code | Operation |
|------|-----------|
| `0x80002048` | Arbitrary 4-byte kernel virtual memory **read** |
| `0x8000204C` | Arbitrary 4-byte kernel virtual memory **write** |
| `0x80002030` | Read Model-Specific Register (MSR) |
| `0x80002040` | Map physical memory into kernel virtual space (later CVEs) |

**Conceptual exploitation path (token stealing):**

```
1. OpenFile("\\.\RTCore64")             // no ACL enforcement on affected versions
2. Enumerate kernel drivers to locate   // NtQuerySystemInformation class 11
   ntoskrnl.exe base address
3. Read PsInitialSystemProcess global   // IOCTL 0x80002048
4. Walk EPROCESS.ActiveProcessLinks     // repeated 4-byte reads
5. Read SYSTEM EPROCESS.Token           // IOCTL 0x80002048
6. Write into own process Token field   // IOCTL 0x8000204C
7. Spawn privileged shell
```

**Adversarial usage (EDR bypass pattern, per Talos / Sophos):**

Ransomware groups including BlackByte have dropped known-vulnerable RTCore64.sys copies — including versions distributed with MSI Center — to remove kernel notification callbacks (`PspCreateProcessNotifyRoutine`, `PspLoadImageNotifyRoutine`) and blind EDR products before deploying payloads.

??? example "Illustrative physical memory map via 0x80002040"
    ```c
    // Map BIOS/firmware physical range into kernel VA for leak
    struct { ULONG64 physAddr; ULONG64 length; ULONG64 mappedVA; } buf;
    buf.physAddr = 0x000E0000;   // BIOS shadow
    buf.length   = 0x20000;
    DeviceIoControl(hDriver, 0x80002040, &buf, sizeof(buf),
                    &buf, sizeof(buf), &ret, NULL);
    // buf.mappedVA → readable kernel VA of physical range
    ```

## Detection

- **Driver hash blocklist:** Use the same hash set documented for CVE-2019-16098 (see [byovd-rtcore64-sys-arbitrary-kernel-r-w](byovd-rtcore64-sys-arbitrary-kernel-r-w.md)). LOLDrivers maintains multiple RTCore64.sys SHA-256 hashes; block all of them regardless of distribution source.
- **Device open monitoring:** Any `CreateFile` call to `\\.\RTCore64` outside of known MSI software is suspicious. MSI Center processes can be allowlisted by path and code-signing cert.
- **Service installation:** Alert on `NtLoadDriver` / `sc create` events installing `RTCore64.sys` from unexpected paths (e.g., user-writable temp directories).
- **ETW / Sysmon:** `ImageLoad` event for `RTCore64.sys`; correlate against the expected MSI installation directory.
- **IOCTL telemetry:** Monitor for `DeviceIoControl` calls with codes `0x80002048` / `0x8000204C` to the RTCore64 device from non-MSI processes.
- **Kernel callback integrity:** Out-of-band verification of `PspCreateProcessNotifyRoutine` array contents (hypervisor or protected kernel agent) detects the EDR-kill pattern.

## Mitigation

- **Microsoft Vulnerable Driver Blocklist:** RTCore64.sys hashes are on the recommended block list; enforce via WDAC `DriverSiPolicy.p7b` or Windows 11 defaults.
- **HVCI:** Hypervisor-Protected Code Integrity limits the damage from arbitrary kernel writes that target code-backed pages and hardens the kernel callback mechanism.
- **WDAC deny policy:** Block by driver hash or by the MSI signing certificate for affected versions. Ensure the deny policy covers all three distribution vectors (Afterburner, MSI Center, Dragon Center).
- **Remove unused MSI tooling:** If MSI Center or Dragon Center is not required, uninstall to eliminate the driver entirely.
- **Privilege separation:** Restrict `SeLoadDriverPrivilege` to the minimum required accounts; standard users should not be able to load drivers even via service creation APIs.
- **Vendor update:** MSI has patched later versions of MSI Afterburner (post-4.6.5.16370). Ensure the installed version is current and check that the updated driver includes ACL restrictions on the device object.

## References

- [Cisco Talos – Exploring vulnerable Windows drivers](https://blog.talosintelligence.com/exploring-vulnerable-windows-drivers/)
- [Sophos – Remove All The Callbacks: BlackByte Ransomware Disables EDR Via RTCore64.sys Abuse](https://www.sophos.com/en-us/blog/blackbyte-ransomware-returns)
- [CyberBit – Exploring real-world MSI Afterburner RTCore driver exploitation](https://www.cyberbit.com/campaign/msi-afterburner-rtcore-driver-exploitation/)
- [NVD – CVE-2022-22077 (Qualcomm Snapdragon – not MSI)](https://nvd.nist.gov/vuln/detail/CVE-2022-22077)
- [LOLDrivers – RTCore64.sys](https://www.loldrivers.io/drivers/e32bc3da-4db1-4858-a62c-6fbe4db6afbd/)
- [byovd-rtcore64-sys-arbitrary-kernel-r-w](byovd-rtcore64-sys-arbitrary-kernel-r-w.md) — confirmed CVE-2019-16098 entry for the same driver class
