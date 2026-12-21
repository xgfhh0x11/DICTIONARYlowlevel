# TPM Genie: Interposer Attacks Against the Trusted Platform Module Serial Bus

> A cheap bus interposer placed on the discrete TPM's serial bus (I2C) man-in-the-middles host↔TPM traffic, letting an attacker spoof PCR measurements, forge attestation quotes, and tamper with the RNG and sealed storage.

## Mechanism

!!! note "The invariant"
    A discrete TPM (dTPM) is a separate chip reached over a low-speed serial bus
    (I2C, LPC, or SPI). The platform trusts the TPM as a hardware root of trust:
    measured boot extends hashes into PCRs, remote attestation signs PCR quotes,
    and sealed storage releases secrets only under the right PCR state. **All of
    this depends on the bus between the CPU and the TPM being trustworthy.** That
    is the unstated invariant TPM Genie breaks: the serial bus is *unauthenticated
    and unencrypted plaintext*. An interposer sitting on the wires sees and can
    rewrite every command/response. So it can return whatever PCR values it likes,
    feed the host a chosen "random" number, or substitute attestation data —
    undermining the root of trust without ever compromising the TPM chip itself.

## Walkthrough

From Jeremy Boone's (NCC Group) public TPM Genie research — an Arduino-based I2C
interposer for discrete TPMs:

1. Physically tap the dTPM's I2C bus (the interposer sits between host and TPM).
2. **Spoof measured boot:** intercept `TPM2_PCR_Extend`/read traffic and present
   forged PCR values so the host believes an untampered boot occurred.
3. **Forge attestation:** manipulate `TPM2_Quote` exchanges to make a remote
   verifier accept a healthy-looking attestation for a compromised platform.
4. **Spoof the RNG:** replace `TPM2_GetRandom` responses with attacker-chosen
   bytes, weakening any key/nonce derived from the TPM RNG.
5. **Driver fuzzing:** by returning malformed responses, the interposer triggers
   parsing/memory-corruption bugs in fragile host-side TPM drivers (Linux kernel,
   bootloaders).

```text
# Conceptual: interposer rewrites a PCR-read response on the I2C bus
host  -> TPM:  TPM2_PCR_Read(pcr=0..7)
TPM   -> host: <real digests>        # interposer overwrites with expected good values
host:          "measured boot OK"     # trust broken
```

!!! warning
    Requires physical access to the TPM bus, but only a ~$50 interposer. The
    research repo ships firmware, a hardware build plan, and attack PoCs. The
    structural lesson: an unauthenticated serial bus is the dTPM's weak point.

## Detection

- Hard to detect from software, since the TPM chip itself is untouched; physical
  inspection / tamper-evidence on the TPM bus is the practical control.
- Anomalous TPM driver parse errors can hint at an interposer injecting malformed
  responses.

## Mitigation

- Use TPM **bus encryption / parameter sessions** (TPM 2.0 salted/HMAC sessions)
  so host↔TPM traffic is authenticated and confidential, defeating passive and
  active interposers.
- Prefer firmware TPM (fTPM) bound to the SoC, or tamper-resistant packaging;
  harden host-side TPM drivers against malformed responses.

## References

- [TPM Genie: Interposer Attacks Against the TPM Serial Bus — NCC Group (Jeremy Boone)](https://www.nccgroup.com/research-blog/tpm-genie-interposer-attacks-against-the-trusted-platform-module-serial-bus/)
- [nccgroup/TPMGenie — whitepaper, firmware, PoCs](https://github.com/nccgroup/TPMGenie)
