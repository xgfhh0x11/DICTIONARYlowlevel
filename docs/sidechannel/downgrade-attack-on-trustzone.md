# Downgrade Attack on TrustZone
> A validly-signed but old, vulnerable Trusted Application can be reloaded onto a patched TrustZone device because the loader lacks anti-rollback.

## Mechanism

!!! note "Bug class: missing version control / anti-rollback on signed trustlets"
    ARM TrustZone splits the SoC into a *normal world* (rich OS, e.g. Android)
    and a *secure world* (a small secure OS plus Trusted Applications, "TAs" /
    "trustlets"). Before the secure OS executes a TA, it verifies the TA's
    cryptographic signature so the normal world cannot inject arbitrary secure
    code. That signature check enforces *authenticity*, but Chen, Zhang, Wang,
    and Wei (RAID 2017) observed it does **not** enforce *freshness*.

    The verification procedure "may use the same verification key and may lack
    proper rollback prevention across versions." Because the signing key is
    stable across releases, every *historical* version of a trustlet that the
    vendor ever signed remains a valid, loadable binary forever. The broken
    invariant is **monotonic version enforcement**: a patched device will happily
    load an old, known-vulnerable-but-validly-signed TA when an attacker
    substitutes it for the current one.

    Threat model: an attacker who already has normal-world root/EL1 control (so
    they can choose which TA image the loader is handed) but who is blocked by
    TrustZone from running secure-world code. The downgrade re-introduces a
    secure-world bug that the vendor already fixed, giving the attacker the
    patched-away exploit primitive back. Affected/tested devices in the paper
    span vendors including Google, Samsung, and Huawei, with a concrete exploit
    against Qualcomm's QSEE.

## Walkthrough

High-level reproduction from the public RAID 2017 paper. No working secure-world
exploit is reproduced here.

??? example "Conceptual rollback flow"
    1. **Inventory:** collect old, validly-signed versions of a target trustlet
       from prior firmware images / OTA archives. A well-known case is the
       Widevine DRM trustlet, whose older version carried **CVE-2015-6639** (a
       QSEE TrustZone privilege-escalation bug fixed in later builds).
    2. **Stage the old image** in normal-world storage where the TA loader will
       pick it up instead of the current version.
    3. **Trigger load:** invoke the TA through the normal-world client API. The
       secure OS validates the signature — which still passes, because the old
       binary was legitimately signed — and **without a version/anti-rollback
       check, loads the vulnerable code.**

        ```text
        normal world (root)  --load(TA_old, sig_old)-->  secure OS
        secure OS: verify(sig_old) == OK   # authentic, but stale
        secure OS: no minimum-version check --> runs vulnerable TA
        ```

    4. **Exploit the resurrected bug** inside the now-loaded vulnerable TA to
       gain secure-world execution / leak secure assets, exactly as the original
       CVE allowed before it was patched.

!!! warning
    The paper notes that vendors use different TA "pattern matching" / loading
    schemes (e.g. Qualcomm QSEE vs. Trustonic Kinibi), so the exact staging step
    differs per platform, but the underlying missing-anti-rollback flaw is the
    common root cause.

## Detection

- **Firmware/version attestation:** record the version of every TA actually
  loaded into the secure world; flag any TA whose version is *older* than the
  newest version ever observed on that device — the defining signal of a
  rollback.
- **Integrity baselines:** maintain a manifest of expected (current) trustlet
  hashes; an MDM/EDR check that finds a known-old hash for a security-relevant
  TA indicates a downgrade attempt.
- **Anomalous TA loads:** loading a deprecated DRM/keystore trustlet (e.g. an
  obsolete Widevine build) on an otherwise up-to-date device is suspicious.
- **OTA/AVB logs:** mismatches between the rollback index in verified-boot
  metadata and the version actually executing.

## Mitigation

- **Anti-rollback / monotonic version counters:** the core fix is to bind each
  signed TA to a minimum version and store the highest-seen version in
  tamper-resistant secure storage or hardware fuses (eFuses / replay-protected
  memory), refusing any image below it.
- **Per-version signing / key rotation:** rotating or version-binding signing
  keys so old binaries cannot be validated by current firmware.
- **Verified Boot rollback index:** Android Verified Boot (AVB) and similar
  schemes blow rollback indices to brick downgraded images; vendors extended
  this protection to secure-world components after this class of attack.
- **Minimize the secure-world TA surface** and promptly retire deprecated
  trustlets so there are fewer historical vulnerable versions to roll back to.

## References

- [Downgrade Attack on TrustZone — Chen, Zhang, Wang, Wei (arXiv:1707.05082)](https://arxiv.org/abs/1707.05082)
- [Paper PDF (arXiv)](https://arxiv.org/pdf/1707.05082)
- [arXiv/ADS abstract record (RAID 2017)](https://ui.adsabs.harvard.edu/abs/2017arXiv170705082C/abstract)
