# Supermicro BMC/firmware update signing flaws
> Design flaws in Supermicro BMC firmware image authentication let an attacker remap signed regions so a malicious update passes signature verification and persists below the OS.

## Mechanism

!!! note
    A Baseboard Management Controller (BMC) is an always-on auxiliary processor that runs its own firmware, independent of the host OS and even of host power state. Its update path is supposed to be guarded by signature verification: only firmware images signed by the vendor should be flashed.

    The disclosed Supermicro flaws break the **invariant that the bytes verified are the bytes executed**. The BMC firmware authentication logic relies on a descriptor table (referred to as `fwmap`, and a related `sig_table`) that declares each firmware region's offset, size, attributes, and signature status. The verifier walks this table to decide which regions to hash for the digest it checks against the signature.

    Because the *attacker controls the table*, they can lie about the layout: inject a crafted region-map entry that remaps the signed regions into one contiguous block to be hashed, while relocating the real (legitimate) bootloader bytes elsewhere and dropping attacker content into the region that actually executes at boot. The hash matches the signed digest, verification passes, but the running code is attacker-chosen. This is a classic **parse-then-trust / TOCTOU-style confusion** in the root-of-trust: the metadata that drives verification is itself unauthenticated and self-describing.

## Walkthrough
High-level, from the public Binarly research and reporting (do not treat as a recipe):

1. **CVE-2024-10237** â€” Original image-authentication bypass. By injecting a custom `fwmap` table entry ahead of the original, an attacker remaps all signed regions into a single contiguous block for hashing while relocating legitimate bootloader data into reserved space, so a modified image still produces the expected, signed digest.
2. **CVE-2025-7937** â€” Patch bypass. Binarly showed Supermicro's first fix was insufficient: by injecting a malicious region map at a controlled offset and abusing the firmware's signature-lookup behavior, crafted images still passed all offset and attribute checks, again permitting arbitrary code at boot by substituting the bootloader region.
3. **CVE-2025-6198** â€” Related flaw in the X13SEM-F `sig_table` implementation, where the image-validation logic running inside the OP-TEE secure environment could be abused to bypass the Root of Trust.

The net effect across all three: a malicious BMC firmware image is accepted, granting persistent code execution at the BMC level and control of both the management controller and, by extension, the host platform.

## Detection
- **Firmware measurement / attestation.** Compare the BMC's measured firmware (TPM/attested digests where available, or out-of-band dumps) against known-good vendor baselines. The attack hides in *layout*, so byte-for-byte comparison of the full image â€” not just the regions the BMC claims are signed â€” is what catches it.
- **Region-map sanity checks.** Defenders and tooling should flag images whose region descriptors (`fwmap`/`sig_table`) contain overlapping regions, duplicate/out-of-order entries, or regions that map signed bytes away from where execution actually occurs.
- **Update provenance and integrity logs.** Audit who/what triggered BMC firmware updates and from where; an unexpected reflash from an unusual management session or host-side path is a strong signal.
- **Out-of-band scanning.** Use firmware-scanning tooling (e.g. Eclypsium/Binarly-style analyzers) to inspect BMC images for known bypass patterns and signature inconsistencies, since the host OS cannot see BMC-resident tampering.

## Mitigation
- **Apply Supermicro's fixes** for CVE-2024-10237, CVE-2025-7937, and CVE-2025-6198; note the first patch was incomplete, so ensure the September-2025 corrective updates (not just the original 2024 fix) are installed.
- **Harden BMC management surface.** Isolate BMC/IPMI on a dedicated management network, restrict access with strong/unique credentials and MFn where supported, and disable unused remote interfaces to deny the foothold needed to push a malicious update.
- **Enforce hardware Root of Trust** where the platform supports it, and verify it is actually enabled â€” CVE-2025-6198 specifically concerned a Root-of-Trust bypass, so RoT alone is necessary but not sufficient without the patched verifier.
- **Establish a firmware baseline and periodic re-attestation** so that a tampered region map is detected by external comparison rather than trusting the BMC's own self-report.

## References
- [Ghost in the Controller: Abusing Supermicro BMC Firmware Verification â€” Binarly](https://www.binarly.io/blog/ghost-in-the-controller-abusing-supermicro-bmc-firmware-verification)
- [Patch Bypassed for Supermicro Vulnerability Allowing BMC Hack â€” SecurityWeek](https://www.securityweek.com/patch-bypassed-for-supermicro-vulnerability-allowing-bmc-hack/)
