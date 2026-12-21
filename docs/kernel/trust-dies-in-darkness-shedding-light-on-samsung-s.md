# Trust Dies in Darkness: Shedding Light on Samsung's TrustZone Keymaster Design (CVE-2021-25444)

> An AES-GCM IV-reuse flaw in Samsung's TrustZone Keymaster Trusted Application lets a privileged attacker who controls the IV decrypt hardware-protected key blobs, with a companion downgrade attack re-enabling the bug on patched devices.

## Mechanism

!!! note "Bug class: cryptographic misuse — attacker-controlled IV defeats AES-GCM confidentiality"
    Android's Hardware-Backed Keystore asks a TrustZone Trusted Application (the **Keymaster TA**) to wrap application keys into opaque *key blobs*. In Samsung's design the wrapping is **AES-GCM** under a per-device hardware key, and the blob carries the ciphertext, the GCM authentication tag, and the **IV (initialization vector)** used to encrypt it.

    AES-GCM has one non-negotiable invariant: **a (key, IV) pair must never be reused.** GCM's keystream and authentication are derived deterministically from the key and IV. If the same IV is used twice under the same key, the XOR of two ciphertexts equals the XOR of their plaintexts — confidentiality collapses, and the GMAC authentication key can be recovered, letting an attacker forge tags.

    The disclosed flaw (CVE-2021-25444) is that the Keymaster TA let the caller **specify the IV** when generating/encrypting a blob, via an undocumented tag (publicly named `KM_TAG_EKEY_BLOB_IV` in the keybuster research). By pinning the IV to a value already used for a *target* blob, an attacker forces a (key, IV) collision under the device's hardware key. The boundary that breaks is the keystore's core promise — that wrapped keys are confidential even to a privileged OS attacker — because **IV reuse turns the hardware-backed encryption into a decryptable oracle**, exposing the protected key material.

!!! warning "Downgrade attack (CVE-2021-25490)"
    Newer Galaxy generations moved to blob formats that do not let the caller pick the IV. The companion vulnerability is a **downgrade**: by setting a version/encoding tag (`KM_EKEY_BLOB_ENC_VER`), an attacker on an otherwise-patched S10/S20/S21 forces the TA to fall back to the legacy `v15` blob path — re-introducing the attacker-controlled IV and the reuse attack. The robust fix had to *remove* the legacy implementation, not merely default away from it.

## Walkthrough

Conceptual reconstruction from the USENIX Security 2022 paper by Shakevsky, Ronen, and Wool and the public keybuster tooling. No keys, offsets, or exploit code.

1. **Reach the TA.** From a privileged Android context, a research client (keybuster) issues raw Keymaster commands, passing parameters the normal HAL hides — crucially the undocumented IV tag.
2. **Pin the IV.** Generate or import a key blob while specifying the *same IV* that protects a target hardware-backed blob, under the same per-device key.
3. **Exploit the GCM collision.** With two ciphertexts sharing a (key, IV) pair, standard AES-GCM IV-reuse cryptanalysis recovers plaintext (the wrapped key) and the authentication subkey.
4. **Blob-version dependence.** The directly vulnerable IV-controllable format is the legacy `v15` blob (Galaxy S8/S9 generation); later devices use `v20`-family formats. The downgrade step (CVE-2021-25490) coerces newer devices back onto the vulnerable legacy path.
5. **Downstream impact.** Recovered keys break the guarantees of Android Keystore, hardware key attestation, and higher-level protocols that rely on it — including **FIDO2/WebAuthn StrongBox-backed credentials** and Google's Secure Key Import — because the "hardware-protected" key can now be extracted in software.

??? example "Why IV reuse is catastrophic in GCM (intuition)"
    GCM is CTR-mode encryption plus a polynomial MAC. CTR's keystream is a function of (key, IV, counter). Reuse the IV and the *same keystream* encrypts two messages, so `C1 ⊕ C2 = P1 ⊕ P2`; if one plaintext is known, the other falls out. Worse, IV/nonce reuse also leaks the GHASH subkey `H`, enabling tag forgery. None of this requires breaking AES itself.

## Detection

- **TA / firmware version inventory.** The decisive signal is patch level: Samsung's August 2021 update fixed CVE-2021-25444 and a later update removed the legacy blob path for CVE-2021-25490. Fleet/MDM reporting of out-of-date Samsung security patch levels flags exposed devices.
- **Anomalous Keymaster usage.** Legitimate apps go through the Android Keystore HAL and never set the raw IV/version tags. Telemetry or instrumentation observing direct Keymaster TA calls that carry an explicit IV tag or an explicit legacy-blob version request is highly suspicious.
- **Privilege context.** Exploitation requires a privileged process talking to the TA; EDR/MDM signals of unexpected privilege escalation or unknown processes accessing the Keymaster device node are upstream indicators.
- **Attestation integrity checks.** Servers that rely on hardware key attestation can watch for attestation responses inconsistent with a healthy, patched device as a backstop.

## Mitigation

- **Apply Samsung's patches.** CVE-2021-25444 (IV reuse) was patched August 2021; CVE-2021-25490 (downgrade) was addressed by *removing* the legacy `v15` blob implementation from S10/S20/S21. Both updates are required for full protection.
- **Never expose IV/nonce control to callers** of an AEAD; IVs must be generated internally and uniqueness enforced (random with sufficient width, or a monotonic counter). This is the architectural lesson of the paper.
- **Don't keep exploitable legacy code paths reachable.** Defaulting away from a vulnerable format is insufficient when a tag can re-select it; remove it.
- **Server-side defense in depth.** Treat hardware attestation as advisory, bind sensitive operations to fresh challenges, and require up-to-date patch levels for high-assurance flows (StrongBox/FIDO2).

## References

- [Trust Dies in Darkness: Shedding Light on Samsung's TrustZone Keymaster Design (USENIX Security 2022 PDF)](https://www.usenix.org/system/files/sec22fall_shakevsky.pdf)
- [shakevsky/keybuster (GitHub)](https://github.com/shakevsky/keybuster)
- [The Hacker News — 100 Million Samsung Galaxy Phones Affected](https://thehackernews.com/2022/02/100-million-samsung-galaxy-phones.html)
