# Intel NUC SMM callout (CVE-2016-8103)

> An SMM call-out in the BIOS of all Intel-branded NUC kits lets a local privileged (ring-0) user reach System Management Mode and take full control of the platform — a ring 0 → ring -2 escalation that can defeat SMM-based SPI flash write protection.

## Mechanism

!!! note
    SMM is the x86 "ring -2" execution mode: its handlers live in **SMRAM**, a
    region locked off from the ring-0 OS, entered only on a System Management
    Interrupt (SMI). The platform's security boundary holds only while inside-SMRAM
    code calls strictly inside-SMRAM targets and gates SMM entry behind proper
    access controls. A **call-out** breaks this: an SMI handler at full SMM
    privilege transfers control through a pointer/structure that lives in normal
    DRAM **outside SMRAM**, which a ring-0 attacker controls. On the affected NUC
    BIOS this manifests as a permissions/access-control flaw (CWE-264) that a
    local privileged user leverages to reach SMM. Once executing at ring -2, the
    attacker can also subvert the **SMM-based SPI flash write protection**
    (`BIOS_CNTL` / `BIOSWE`/`BLE` smi-on-write logic), enabling persistent BIOS
    implants that survive OS reinstall.

## Walkthrough

From the NVD entry (which references Intel advisory INTEL-SA-00057), NVD states:
"*SMM call out in all Intel Branded NUC Kits allows a local privileged user to
access the System Management Mode and take full control of the platform.*"

1. The NUC BIOS registers an SMI handler that, on entry, transfers control or
   reads structures from DRAM outside SMRAM (the call-out), guarded by
   insufficient access controls (CWE-264).
2. A local attacker already at ring 0 / administrative privilege influences the
   outward call target or invokes the path with crafted state.
3. Raising the SMI drives the trusted handler into attacker-influenced execution
   *inside SMRAM*, escalating ring 0 → ring -2.
4. With SMM control, the attacker can disable the SMM-enforced SPI flash write
   protection and write the BIOS region, planting persistent firmware code.

??? example "Conceptual escalation path (illustrative, not weaponized)"
    ```text
    # representative class behaviour from the public advisory -- NOT a working chain
    # 1. local ring-0 actor influences the call-out target / SMI input state
    # 2. trigger the SMI -> handler calls out into attacker-controlled memory
    # 3. ring -2 reached -> clear BIOSWE/BLE protection, write SPI flash region
    ```

!!! warning
    NVD scores CVE-2016-8103 at CVSS 3.0 6.7 (MEDIUM,
    `AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`); Intel rated it "Important." Exploitation
    requires existing local privilege. Update to the BIOS version named in
    INTEL-SA-00057 for the specific NUC model.

## Detection

- **CHIPSEC**: `chipsec_main -m common.smm` and `tools.smm.smm_ptr` to surface
  SMI handlers that call out to unsafe pointers; `chipsec_main -m common.bios_wp`
  to verify SPI flash write protection (`BIOSWE`/`BLE`/`SMM_BWP`/PRx) is correctly
  configured and locked.
- Confirm SMRAM is locked (`common.smm` / SMRR) and `SMM_Code_Chk_En` where the
  generation supports it.
- Compare the installed BIOS version against the fixed version in INTEL-SA-00057.

## Mitigation

- Update affected Intel NUC kits to the fixed BIOS named in INTEL-SA-00057 (covers
  5th/6th-gen Core NUC models and Compute Stick variants such as NUC6i7KYB,
  NUC5i5RYB, STK2M3W64CC, DN2820FYB).
- Eliminate the call-out: keep all SMI-handler call targets inside SMRAM and gate
  SMM entry with correct access controls.
- Hardware backstops: locked SMRAM (SMRR / D_LCK), `SMM_Code_Chk_En`, and SMM-set
  SPI flash write protection (`SMM_BWP` / protected ranges) to prevent persistence.

## References

- [NVD: CVE-2016-8103](https://nvd.nist.gov/vuln/detail/CVE-2016-8103) (references Intel advisory INTEL-SA-00057)
