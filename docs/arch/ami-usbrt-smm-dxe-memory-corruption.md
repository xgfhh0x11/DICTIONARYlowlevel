# AMI UsbRt SMM/DXE memory corruption (CVE-2020-27339)

> A combined DXE/SMM driver fails to validate the SMM communication buffer (CommBuffer / CommBufferSize), letting a privileged OS caller corrupt firmware or OS memory across the ring-0 -> SMM (ring -2) boundary.

## Mechanism

!!! note
    System Management Mode (SMM) is the most privileged execution context on
    x86 ("ring -2"): it runs out of locked SMRAM, is entered via a System
    Management Interrupt (SMI), and is invisible to the OS and hypervisor.
    Firmware exposes SMI handlers so the OS can request privileged services;
    the OS passes arguments through a shared **SMM communication buffer**
    (`CommBuffer`) of length `CommBufferSize`, which by design lives in normal
    (OS-controlled) memory outside SMRAM.

    The security invariant an SMI handler MUST uphold is: **never trust the
    pointers, sizes, or embedded structures coming from the CommBuffer.**
    Specifically it must confirm that `CommBuffer`/`CommBufferSize` (and any
    pointers nested inside them) do *not* overlap SMRAM before reading or
    writing through them. If a handler dereferences an attacker-supplied
    pointer or copies an attacker-chosen length without that check, a ring-0
    attacker can make SMM code read or write arbitrary memory — including
    SMRAM itself. That is a classic SMM **confused-deputy / memory-corruption**
    primitive and the path to arbitrary SMM code execution, SPI-flash writes,
    and firmware persistence beneath the OS.

    CVE-2020-27339 is this exact bug class. Note on attribution: while this
    note is filed under the long-running "AMI UsbRt" SMM attack-surface
    lineage (the Aptio USB runtime SMM driver family that Binarly and others
    have repeatedly found defective), the authoritative NVD/CVE record for
    **CVE-2020-27339 specifically describes Insyde InsydeH2O 5.x** SMM drivers
    that "did not correctly validate the CommBuffer and CommBufferSize
    parameters, allowing callers to corrupt either the firmware or the OS
    memory." The mechanism — an SMM handler trusting an unvalidated CommBuffer
    — is the same defect class regardless of vendor.

## Walkthrough

The flaw is reached from OS kernel privilege (ring 0). Conceptually:

```
[ring-0 attacker (OS kernel)]
   prepare CommBuffer:  embed pointer / size pointing into SMRAM or arbitrary memory
   trigger SMI  (software SMI, e.g. write to APMC port 0xB2)
        |
        v
[vulnerable SMM driver's SMI handler]
   reads CommBuffer/CommBufferSize WITHOUT checking SMRAM overlap
   read/write through attacker-controlled pointer
        |
        v
[SMRAM / firmware / OS memory corruption  ->  arbitrary SMM code execution]
```

Per the NVD entry, the InsydeH2O 5.x drivers named for CVE-2020-27339 are
storage-stack SMM/DXE drivers: **AhciBusDxe, IdeBusDxe, NvmExpressDxe,
SdHostDriverDxe, and SdMmcDeviceDxe**. The assigned weakness is CWE-20
(Improper Input Validation); NVD records CVSS v3.1 base **6.7**
(`AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`).

??? example "Why it matters even at 'medium' severity"
    The CVSS local/high-privilege requirement understates impact: an attacker
    who already has ring-0 (kernel) code execution can use this to break *into
    SMM*, which sits below the OS trust boundary. From SMM an attacker can
    disable SPI-flash write protections and install persistent firmware
    implants that survive OS reinstalls and evade OS-level defenses — the
    central reason SMM CommBuffer-validation bugs are treated as serious in
    firmware security.

!!! warning
    The broader "AMI UsbRt" lineage (INTEL-SA-00057 / "Aptiocalypsis", first
    reported in 2016) demonstrates how durable this class is: equivalent SMM
    pointer/CommBuffer-validation defects keep reappearing across vendors and
    product generations. Do not assume a single patch closes the whole surface.

## Detection

Firmware analysis tooling (e.g. CHIPSEC's SMM/CommBuffer checks, Binarly's
scanners) can flag SMI handlers that dereference CommBuffer pointers without
SMRAM-overlap validation. At runtime, unexpected SMI activity correlated with
crafted port-0xB2 writes is a possible indicator, though SMM is largely opaque
to the OS.

## Mitigation

Apply the vendor firmware/BIOS update (for CVE-2020-27339, Insyde's
SA-2021001; for AMI Aptio-lineage issues, the corresponding AMI/CERT-CC
advisories). The structural fix is for every SMI handler to validate that
`CommBuffer`/`CommBufferSize` and all nested pointers lie entirely outside
SMRAM (and within expected OS memory) before any access — exactly the check
the vulnerable handlers omitted.

## References

- [CVE-2020-27339 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2020-27339)
- [Insyde advisory SA-2021001](https://www.insyde.com/security-pledge/SA-2021001)
- [Repeatable Failures: AMI UsbRt (Binarly)](https://www.binarly.io/blog/ami-usbrt-repeatable-failures-a-6-year-old-attack-vector-still-affecting-millions-of-enterprise-devices)
