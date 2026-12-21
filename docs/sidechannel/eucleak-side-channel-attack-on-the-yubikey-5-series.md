# EUCLEAK Side-Channel Attack on the YubiKey 5 Series (CVE-2024-45678)

> An electromagnetic side channel against a non-constant-time Extended Euclidean modular inversion in the Infineon cryptographic library, enabling ECDSA private-key extraction (and FIDO device cloning) given physical access.

## Mechanism

!!! note "Bug class: data-dependent timing/EM leakage in modular inversion"
    ECDSA signing computes the modular inverse `k^-1 mod n` of a per-signature
    secret nonce `k`. The Infineon cryptographic library running on the SLE78
    secure element implements this inversion with a **non-constant-time
    Extended Euclidean Algorithm (EEA)**. The invariant a secure element is
    supposed to uphold is that *secret-dependent intermediate values must not
    influence observable physical behavior* (time, power, EM). EEA violates
    this: the sequence of quotient/subtraction steps depends on the operand
    values, so the electromagnetic emanations during the inversion correlate
    with bits of the secret nonce `k`. Because ECDSA's signature equation
    `s = k^-1 (h + r·d) mod n` ties `k` to the long-term private key `d`,
    recovering enough information about several nonces `k` lets an attacker
    solve a lattice/HNP problem for `d`. The boundary crossed is the secure
    element's promise that the private key never leaves the chip — it does not
    leave directly, but it is reconstructed from physical leakage of the
    intermediate inversion. NinjaLab reports the flaw went undetected for
    ~14 years across roughly 80 Common Criteria evaluations.

## Walkthrough

The public NinjaLab whitepaper (Roche, 2024) describes a conceptual,
physical-access attack chain.

??? example "High-level reproduction (from the public whitepaper)"
    1. **Understand the target library.** The researchers obtained a JavaCard
       open platform (Feitian A22) built on a comparable Infineon SLE78 to
       reverse-engineer the Infineon ECDSA / modular-inversion implementation.
    2. **Open the device and place an EM probe.** Physical access to the
       YubiKey is required; the case is opened and a near-field EM probe is
       positioned over the secure element.
    3. **Trigger many signatures.** The device is asked to produce ECDSA
       signatures (e.g. via the FIDO/U2F flow) while EM traces are captured
       around the `k^-1 mod n` computation.
    4. **Extract nonce leakage.** Side-channel analysis of the EEA execution
       recovers partial information about each ephemeral nonce `k`.
    5. **Solve for the key.** Partial-nonce data across many signatures feeds a
       lattice attack (Hidden Number Problem) that reconstructs the long-term
       ECDSA private key `d`, allowing a clone of the FIDO credential.

    Reported cost is on the order of minutes of measurement plus specialized
    (oscilloscope/EM) equipment and expertise — not a remote or scalable attack.

## Detection

!!! warning "Largely undetectable on the host"
    EUCLEAK requires physical possession and disassembly of the token, so there
    are no software, EDR, or telemetry signals on the host being authenticated.
    Defensive signals are physical/operational:

    - **Chain-of-custody / tamper evidence** — a token that has been opened,
      re-cased, or was out of the owner's control for an extended period.
    - **FIDO attestation & registration anomalies** — unexpected new
      authenticator registrations, or a credential used from two places
      (the original and a clone) close in time.
    - **Firmware-version inventory** — enumerating deployed YubiKeys for
      firmware `< 5.7.0` (and YubiHSM 2 `< 2.4.0`) flags vulnerable hardware.

## Mitigation

!!! note "Replace vulnerable firmware; rely on phishing-resistant defense in depth"
    - **YubiKey firmware 5.7+ / YubiHSM 2 2.4.0+** replace the Infineon
      cryptographic library with Yubico's own constant-time implementation.
      Firmware on YubiKeys is **not field-upgradeable**, so mitigation means
      replacing affected hardware.
    - **Infineon patch** to the cryptographic library was developed (subject to
      re-certification); other SLE78-based products (TPMs, smartcards, e-passports,
      crypto wallets) depend on their vendors shipping the fixed library.
    - **Operational controls:** require physical possession; register a second
      backup authenticator; monitor for new credential registrations; use
      account-level phishing-resistant MFA so a single cloned key is not
      sufficient. The attack does not weaken FIDO's phishing resistance for
      keys that are not physically captured.

## References

- [NinjaLab — EUCLEAK](https://ninjalab.io/eucleak/)
- [EUCLEAK whitepaper (PDF, Roche 2024)](https://ninjalab.io/wp-content/uploads/2024/09/20240903_eucleak.pdf)
- [Cryptology ePrint Archive 2024/1380](https://eprint.iacr.org/2024/1380)
- [Yubico Security Advisory YSA-2024-03](https://www.yubico.com/support/security-advisories/ysa-2024-03/)
- [CVE-2024-45678 (GitHub Advisory GHSA-cf4q-v7mm-g53q)](https://github.com/advisories/GHSA-cf4q-v7mm-g53q)
