# Insyde SWSMI CommBuffer pointer not validated (CVE-2021-33626)

> An InsydeH2O SWSMI handler (SmmResourceCheckDxe) accepts a QWORD CommBuffer pointer without proving it lies outside SMRAM, letting a ring-0 caller steer SMM writes into SMRAM and corrupt it — up to arbitrary code execution at ring -2.

## Mechanism

!!! note
    SMM code in **SMRAM** communicates with the OS through a shared **SMM
    Communication Buffer (CommBuffer)** that lives in normal DRAM. The trust
    invariant for any SMI handler is: **every pointer reachable from
    attacker-supplied CommBuffer data must be validated to point *outside* SMRAM
    (and within expected bounds) before the handler dereferences or writes through
    it.** The standard EDK II check is `SmmIsBufferOutsideSmmValid()`. When a
    handler reads a raw QWORD out of the CommBuffer and treats it as a destination
    pointer **without** that check, a ring-0 attacker can plant an address that
    points *back into SMRAM*. The trusted SMM handler then performs a write — at
    full ring -2 privilege — to a location the attacker chose, corrupting SMRAM
    data or code. This is the **confused-deputy** form of SMM compromise: the
    handler is trusted, but it acts on an unvalidated pointer the attacker
    controls (see
    [commbuffer-smm-pointer-not-in-smram.md](commbuffer-smm-pointer-not-in-smram.md)).

## Walkthrough

From the Insyde advisory (SA-2022021) and NVD for CVE-2021-33626, the affected
driver is **SmmResourceCheckDxe**. NVD describes it as "*a vulnerability [that]
exists in SMM ... that registers a SWSMI handler that does not sufficiently check
or validate the allocated buffer pointer (QWORD values for CommBuffer). This can
be used by an attacker to corrupt data in SMRAM memory and even lead to arbitrary
code execution.*" Binarly tracked it as BRLY-2021-013.

1. `SmmResourceCheckDxe` registers a software SMI handler reachable from the OS
   via the SMM communication protocol.
2. The handler reads a QWORD field from the CommBuffer and uses it as a memory
   pointer **without** calling the SMRAM-range/bounds validation.
3. A ring-0 attacker fills that QWORD with an address inside the SMRAM range.
4. Raising the SW SMI makes the handler write through the attacker-chosen pointer
   *inside SMRAM*, corrupting SMRAM → potential ring -2 code execution.

??? example "Unchecked CommBuffer pointer pattern (illustrative, not weaponized)"
    ```c
    // vulnerable shape (conceptual):
    UINT64 dst = *(UINT64 *)(CommBuffer + OFF);   // QWORD taken straight from caller
    *(UINT64 *)dst = value;                        // write with NO range check

    // required shape:
    if (!SmmIsBufferOutsideSmmValid(dst, sizeof(value))) return EFI_ACCESS_DENIED;
    ```

!!! warning
    Scores vary by source: Insyde SA-2022021 lists CVSS 8.2
    (`AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H`); NVD lists 7.8
    (`AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`), CWE-829. This is one of the Insyde
    "23 vulnerabilities" cluster
    (see [insydeh2o-smm-memory-corruption-cluster.md](insydeh2o-smm-memory-corruption-cluster.md)).

## Detection

- **CHIPSEC**: `chipsec_main -m common.smm` plus the `tools.smm.smm_ptr` fuzzer to
  fuzz CommBuffer pointer fields and detect SMI handlers that write to
  attacker-supplied addresses; confirm SMRAM lock.
- **Binarly FwHunt**: scan SPI dumps with the BRLY-2021-013 rule for the
  `SmmResourceCheckDxe` unchecked-pointer pattern.
- Static review: flag any SMI handler that derives a write destination from
  CommBuffer contents without `SmmIsBufferOutsideSmmValid()` / equivalent range
  and overflow checks.

## Mitigation

- Apply InsydeH2O updates: Kernel 5.1 → 05.16.23, 5.2 → 05.26.23, 5.3 → 05.35.23,
  5.4 → 05.43.23, 5.5 → 05.51.23 (per SA-2022021), via the platform/OEM vendor.
- Validate every CommBuffer-derived pointer with `SmmIsBufferOutsideSmmValid()`
  (or equivalent) for both range (outside SMRAM) and bounds before any
  dereference or write.
- Hardware backstops: locked SMRAM (SMRR / D_LCK), `SMM_Code_Chk_En`, and an SMM
  supervisor / deprivileging layer where supported.

## References

- [Insyde Security Advisory SA-2022021 (CVE-2021-33626)](https://www.insyde.com/security-pledge/SA-2022021)
- [NVD: CVE-2021-33626](https://nvd.nist.gov/vuln/detail/CVE-2021-33626)
- [CERT/CC VU#796611: InsydeH2O UEFI software impacted by multiple SMM vulnerabilities](https://kb.cert.org/vuls/id/796611)
