# SMRAM not locked (D_LCK / SMRAMC)

> If firmware never sets the `D_LCK` bit in the `SMRAMC` register, the
> compatibility SMRAM (CSEG) decode can be reopened from ring 0, letting the OS
> read and write SMM memory while the CPU is not in SMM.

## Mechanism

!!! note "An unlocked decode control exposes SMM memory"
    Compatibility SMRAM (CSEG) decode and access are configured through the
    `SMRAMC` register. Two relevant bits:

    - **`D_OPEN`**: when set, SMRAM is decoded/accessible even outside SMM.
    - **`D_LCK`**: when set, it **locks** the SMRAMC configuration — `D_OPEN` can
      no longer be changed, and SMRAM stays protected.

    BIOS is supposed to set `D_LCK` early so the decode is frozen closed. If it
    does not, ring-0 software can set `D_OPEN` itself and then read/write the
    SMRAM region while the CPU is in normal mode — directly reading SMM secrets
    or planting an SMM rootkit. The broken invariant: *"SMRAM is only accessible
    while executing in SMM."* This configuration issue dates to the 2006 paper
    *Security Issues Related to Pentium System Management Mode*. CHIPSEC's
    `common.smm` module reads `SMRAMC` and checks that `D_LCK` is set.

## Walkthrough

```bash
# CHIPSEC checks SMRAMC[D_LCK].
sudo python chipsec_main.py -m common.smm
```

Interpretation:

```text
[+] D_LCK is set, SMRAM is locked              -> PASS
[-] D_LCK is not set; SMRAM can be accessed
    even when the CPU is not in SMM            -> FAIL
```

Conceptual abuse on a FAIL platform (defensive):

```text
1. From ring 0, set SMRAMC[D_OPEN] (D_LCK was never set, so this is allowed).
2. SMRAM (CSEG) now decodes in normal mode -> read SMM code/data or write it.
```

Expected result on an unlocked platform: arbitrary SMRAM read/write from the OS;
on a locked platform, `D_OPEN` is immutable and access is denied.

## Detection

- CHIPSEC `common.smm` reporting `D_LCK` not set.
- Firmware attestation covering SMRAMC lock state.

## Mitigation

- Firmware must set `SMRAMC[D_LCK]` early in boot; apply vendor updates.
- This locks only legacy CSEG; modern TSEG SMRAM is additionally protected by
  SMRR and DMA protection — see [SMRR misconfiguration](smrr-misconfiguration.md)
  and [SMRAM cache-poisoning](smram-cache-poisoning.md) for complementary
  controls.

## References

- [chipsec common.smm module documentation](https://chipsec.github.io/modules/chipsec.modules.common.smm.html)
