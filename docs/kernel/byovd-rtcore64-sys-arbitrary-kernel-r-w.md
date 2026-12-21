# BYOVD - RTCore64.sys arbitrary kernel R/W (CVE-2019-16098)

> MSI Afterburner's legitimately signed kernel driver exposes IOCTLs accessible by any authenticated user that provide arbitrary kernel virtual memory read/write and MSR access — abused by RobbinHood and BlackByte ransomware to silently kill EDR products at the kernel callback level.

## Mechanism

!!! note
    `RTCore64.sys` registers its IOCTL dispatch without restricting callers to privileged processes. The I/O control codes directly read and write arbitrary kernel virtual addresses and Model-Specific Registers (MSRs) — primitives normally gated behind `SeLoadDriverPrivilege` or direct hardware access. Any authenticated local user can open `\\.\RTCore64`, issue these IOCTLs, and perform unconstrained kernel memory operations. This violates Microsoft's own guideline that IOCTL codes permitting arbitrary kernel memory access are inherently dangerous regardless of driver signing.

## Walkthrough

**Affected driver:** `RTCore64.sys` (and `RTCore32.sys`) shipped with Micro-Star MSI Afterburner 4.6.2.15658 and earlier versions.

**CVE:** CVE-2019-16098 (CVSS 7.8 HIGH; CWE-125/CWE-787; published 2019-09-11).

**Device symbolic link:** `\\.\RTCore64`

**IOCTL codes (from public research):**

| Code | Operation |
|------|-----------|
| `0x80002030` | Read from a Model-Specific Register (MSR) |
| `0x80002048` | Arbitrary 4-byte kernel virtual memory **read** |
| `0x8000204C` | Arbitrary 4-byte kernel virtual memory **write** |

**Conceptual input buffer for read (0x80002048):**

```
Offset 0x00:  [source kernel address]   // address to read from
Offset 0x08:  [output field]            // receives the 4-byte value
```

**Token-stealing exploitation path:**

```
1. OpenFile("\\.\RTCore64")             // any authenticated user
2. Locate ntoskrnl.exe base             // via EnumDeviceDrivers / NtQuerySystemInformation
3. Read PsInitialSystemProcess          // IOCTL 0x80002048 → SYSTEM EPROCESS pointer
4. Walk EPROCESS.ActiveProcessLinks     // find own EPROCESS
5. Read SYSTEM EPROCESS Token field     // IOCTL 0x80002048
6. Write SYSTEM token into own EPROCESS // IOCTL 0x8000204C
7. Spawn privileged shell
```

**Real-world BYOVD kill-chain (BlackByte ransomware, 2022, per Sophos):**

```
1. Drop RTCore64.sys into %APPDATA%\Roaming\
2. Register as a service → driver loads
3. Read kernel version from ntoskrnl.exe PE headers
4. Look up offsets for PspCreateProcessNotifyRoutine,
   PspCreateThreadNotifyRoutine, PspLoadImageNotifyRoutine
   (hardcoded encrypted table of ~1,000 version-specific offsets)
5. Enumerate callback array entries via 0x80002048
6. Compare driver names against list of >1,000 EDR/AV driver names
7. Zero out matching callback pointers via 0x8000204C
8. Deploy ransomware payload with EDR blind
```

??? example "RTCore64 kernel read (illustrative DeviceIoControl call)"
    ```c
    // Read 4 bytes from kernel address 'kernAddr'
    struct { ULONG64 addr; ULONG64 result; } buf = { kernAddr, 0 };
    DeviceIoControl(hDriver, 0x80002048,
                    &buf, sizeof(buf),
                    &buf, sizeof(buf),
                    &bytesRet, NULL);
    // buf.result now contains *(ULONG*)kernAddr
    ```

## Detection

- **Driver hash blocklist:** LOLDrivers documents six SHA-256 hashes for known RTCore64.sys variants (LOLDrivers UUID `e32bc3da-4db1-4858-a62c-6fbe4db6afbd`):
  - `01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd`
  - `cdd2a4575a46bada4837a6153a79c14d60ee3129830717ef09e0e3efd9d00812`
  - `f1c8ca232789c2f11a511c8cd95a9f3830dd719cad5aa22cb7c3539ab8cb4dc3`
  - `ad215185dc833c54d523350ef3dbc10b3357a88fc4dde00281d9af81ea0764d5`
  - `d9a2bf0f5ba185170441f003dc46fbb570e1c9fdf2132ab7de28b87ba7ad1a0c`
  - `22e125c284a55eb730f03ec27b87ab84cf897f9d046b91c76bea2b5809fd51c5`
  (Full list: [loldrivers.io](https://www.loldrivers.io/drivers/e32bc3da-4db1-4858-a62c-6fbe4db6afbd/))
- **Service/driver creation:** Alert on `sc create` or `NtLoadDriver` events that install `RTCore64.sys` outside the MSI Afterburner installation path.
- **Device open:** `CreateFile` on `\\.\RTCore64` from any process that is not MSI Afterburner (`MSIAfterburner.exe`).
- **IOCTL telemetry:** EDR or kernel filter driver logging `0x80002048` / `0x8000204C` against the RTCore64 device.
- **Kernel callback enumeration:** Monitoring for mass zeroing of `PspCreateProcessNotifyRoutine` entries is a high-fidelity behavioral indicator of the BlackByte/RobbinHood pattern.
- **ETW + Sysmon:** YARA and Sigma rules for RTCore64.sys are maintained on LOLDrivers GitHub.

## Mitigation

- **Microsoft Vulnerable Driver Blocklist:** RTCore64.sys is included in Microsoft's recommended block list. Windows 11 and Windows Server 2022 enforce this by default; earlier systems can apply the block via WDAC `DriverSiPolicy.p7b`.
- **HVCI:** Prevents installation of drivers that fail integrity checks; also limits the utility of arbitrary kernel writes that target code pages protected by HVCI.
- **WDAC custom policy:** Deny by hash or by MSI signing certificate for the affected driver version.
- **Uninstall MSI Afterburner if unused:** Removes the driver from the attack surface entirely.
- **Kernel callback monitoring:** Deploy a protected EDR that registers callbacks via `ObRegisterCallbacks` and validates the callback table integrity out-of-band (e.g., via a protected hypervisor agent).
- **Driver hardening (development):** IOCTL callers must be restricted via `IoCreateDeviceSecure` with an explicit DACL; never expose kernel memory access to unprivileged users.

## References

- [NVD – CVE-2019-16098](https://nvd.nist.gov/vuln/detail/cve-2019-16098)
- [Sophos – Remove All The Callbacks: BlackByte Ransomware Disables EDR Via RTCore64.sys Abuse](https://www.sophos.com/en-us/blog/blackbyte-ransomware-returns)
- [Picus Security – BlackByte Ransomware Bypasses EDR Products via RTCore64.sys Abuse](https://www.picussecurity.com/resource/blog/blackbyte-ransomware-bypasses-edr-products-via-rtcore64.sys-abuse)
- [LOLDrivers – RTCore64.sys](https://www.loldrivers.io/drivers/e32bc3da-4db1-4858-a62c-6fbe4db6afbd/)
- [seg-fault.gitbook.io – RTCore64.sys CVE-2019-16098 exploitation walkthrough](https://seg-fault.gitbook.io/researchs/windows-security-research/exploit-development/rtcore64.sys-cve-2019-16098)
- [CyberBit – Exploring real-world MSI Afterburner RTCore driver exploitation](https://www.cyberbit.com/campaign/msi-afterburner-rtcore-driver-exploitation/)
