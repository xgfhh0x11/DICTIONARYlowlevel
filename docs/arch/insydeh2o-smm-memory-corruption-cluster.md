# InsydeH2O SMM memory corruption cluster (CVE-2021-45969/45970/45971)

> Binarly's "23 vulnerabilities" disclosure in InsydeH2O UEFI (CERT VU#796611): a cluster of SMM SWSMI handlers — including SdHostDriver, IdeBusDxe, AhciBusDxe — that fail to validate CommBuffer pointers/lengths, yielding out-of-bounds writes into SMRAM and ring -2 compromise.

## Mechanism

!!! note
    The shared invariant across this cluster is the same one that protects every
    SMM communication path: **an SMI handler running inside SMRAM must validate
    every caller-supplied pointer and length from the CommBuffer before it reads or
    writes through them.** When a handler trusts a raw pointer or size field
    (`CommBufferData`) without confirming the target is outside SMRAM and within
    bounds, an attacker who controls the CommBuffer turns the trusted handler into
    a confused deputy: it performs an **out-of-bounds write** that can land inside
    SMRAM, corrupting SMM code or data. Because the handler executes at ring -2,
    a successful corruption escalates from ring 0 to full platform control,
    surviving OS reinstall. Binarly grouped the 23 issues as ~10 SMM privilege
    escalations, ~12 SMM memory corruptions, and 1 DXE memory corruption; this page
    treats the three CVSS-flagged SMM/storage-driver corruptions as
    representatives of the class.

## Walkthrough

From CERT/CC VU#796611 and Insyde's advisories, the three highlighted CVEs are
SMM SWSMI handlers in storage-related drivers:

- **CVE-2021-45971** — **SdHostDriver** (Binarly BRLY-2021-012). NVD: "*a SWSMI
  handler that does not sufficiently check or validate the allocated buffer
  pointer (CommBufferData).*" CVSS 8.2, **CWE-787 Out-of-bounds Write**.
- **CVE-2021-45970** — **IdeBusDxe** (BRLY-2021-015).
- **CVE-2021-45969** — **AhciBusDxe** (BRLY-2021-016).

Representative conceptual path (shared by the cluster):

1. A storage SMM driver registers a SWSMI handler reachable from the OS via the
   SMM communication protocol.
2. The handler reads a pointer/length field from the CommBuffer (`CommBufferData`)
   and uses it as a write destination **without** validating range/bounds.
3. A ring-0 attacker plants a pointer/size that resolves into the SMRAM range.
4. Raising the SW SMI drives the handler into an **out-of-bounds write inside
   SMRAM** → SMRAM corruption → potential ring -2 code execution.

??? example "Unchecked CommBufferData pattern (illustrative, not weaponized)"
    ```c
    // conceptual shape shared across the cluster:
    UINT64 ptr = *(UINT64 *)(CommBuffer + OFF);   // CommBufferData, attacker-set
    CopyMem((VOID *)ptr, src, len);                // OOB write, no SMRAM range check
    // required: SmmIsBufferOutsideSmmValid(ptr, len) before the copy
    ```

!!! warning
    Affected vendors per VU#796611 include Insyde and downstream OEMs (Fujitsu,
    Atos/Bull, Aruba; status "unknown" for many others at disclosure). Press
    coverage citing CVSS 9.8 for these three refers to one scoring source; NVD
    scores the SMM ones lower (e.g. CVE-2021-45971 = 8.2). Two other cluster
    members are documented separately:
    [insyde-int15servicesmm-smm-callout.md](insyde-int15servicesmm-smm-callout.md)
    (CVE-2021-42060) and
    [insyde-swsmi-commbuffer-pointer-not-validated.md](insyde-swsmi-commbuffer-pointer-not-validated.md)
    (CVE-2021-33626).

## Detection

- **CHIPSEC**: `chipsec_main -m common.smm` and the `tools.smm.smm_ptr` SMI
  fuzzer to fuzz CommBuffer pointer/length fields and catch handlers that write
  to attacker-supplied addresses; verify SMRAM lock and `SMM_Code_Chk_En`.
- **Binarly FwHunt**: scan SPI flash dumps with the BRLY-2021-012/-015/-016 rule
  set (SdHostDriver / IdeBusDxe / AhciBusDxe).
- Static review: enumerate all registered SWSMI handlers and confirm each
  validates CommBuffer pointers and lengths before dereference.

## Mitigation

- Apply InsydeH2O updates: Kernel 5.1 → 05.16.25, 5.2 → 05.26.25, 5.3 → 05.35.25,
  5.4 → 05.43.25, 5.5 → 05.51.25 (for the three CVEs, per Insyde), through the
  platform/OEM vendor; use LVFS/`fwupd` where available.
- Validate every CommBuffer-derived pointer and length with
  `SmmIsBufferOutsideSmmValid()` (or equivalent) before any read/write.
- Hardware backstops: locked SMRAM (SMRR / D_LCK), `SMM_Code_Chk_En`, and SMM
  supervisor / deprivileging where supported.

## References

- [CERT/CC VU#796611: InsydeH2O UEFI software impacted by multiple vulnerabilities in SMM](https://kb.cert.org/vuls/id/796611)
- [NVD: CVE-2021-45971 (SdHostDriver, CWE-787)](https://nvd.nist.gov/vuln/detail/CVE-2021-45971)
- [Insyde Security Advisory SA-2022021 (CVE-2021-33626, same cluster)](https://www.insyde.com/security-pledge/SA-2022021)
