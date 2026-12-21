# TrustZone Kernel Privilege Escalation (CVE-2016-2431)

> A two-stage Android chain that escalates from a compromised QSEE trustlet (CVE-2015-6639) into the Qualcomm TrustZone secure-world kernel (CVE-2016-2431) via unvalidated syscall pointers.

## Mechanism

!!! note "Bug class / invariant"
    Qualcomm's secure world has two privilege layers: QSEE *trustlets* (secure userspace) and
    the **TrustZone kernel** (secure supervisor). The invariant is that a trustlet — even a
    compromised one — must not be able to subvert the TZ kernel, which mediates physical memory,
    fuses, and hardware protections for the whole secure world.

    **CVE-2015-6639** breaks the normal→secure boundary: the Widevine DRM trustlet performs an
    unchecked `memcpy` from the command buffer into a global buffer using an attacker-supplied
    length, corrupting secure-world state and yielding code execution inside QSEE.

    **CVE-2016-2431** then breaks the trustlet→TZ-kernel boundary: the TZ kernel inadequately
    validates user-supplied pointers in cipher-parameter syscalls (`qsee_cipher_get_param` /
    `qsee_cipher_set_param`). Treating an attacker pointer as a trusted kernel pointer turns the
    syscall into an arbitrary read/write primitive in the secure kernel.

The conceptual theme is a **confused-deputy** chain: a missing length check (overflow) gets the
attacker into QSEE, and a missing pointer-provenance check (CWE-20-style validation gap) lets
that QSEE foothold rewrite TZ-kernel memory.

## Walkthrough

!!! warning "Conceptual only"
    High-level model from Gal Beniamini's public "Bits, Please!" writeups. No exploit code,
    offsets, or gadget chains are reproduced.

1. **Enter QSEE (CVE-2015-6639).** A normal-world app reaches the Widevine trustlet through
   QSEECOM and triggers the fully-controlled `memcpy`, corrupting a secure-world structure to
   gain code execution inside QSEE.
2. **Reach the TZ-kernel syscall (CVE-2016-2431).** From QSEE, the attacker invokes the
   cipher-parameter syscalls with crafted pointer arguments the TZ kernel fails to validate.
3. **Build read/write.** Chaining the get/set primitives yields arbitrary secure-kernel
   read and write.
4. **Pivot into the secure kernel.** Conceptually the attacker writes code to an executable
   secure page, flushes the instruction cache, and relaxes memory protections (DACR) to run
   in TZ-kernel context.

## Detection

!!! note "Host / telemetry signals"
    - **Anomalous QSEECOM activity:** untrusted apps invoking the Widevine/cipher trustlet
      interfaces with unusual command buffers.
    - **Secure-world instability:** `tz`/`qseecom` kernel-log errors, TEE resets, or unexpected
      secure-world faults correlated to one app.
    - **Fleet attestation:** detect devices running below the May 2016 patch level, or trustlets
      whose version predates the fix (rollback abuse).

## Mitigation

!!! note "Patch & hardening"
    - **Apply the Android May 2016 security bulletin** (and keep current); this is the primary fix.
    - **Validate pointer provenance in the TEE.** Secure-kernel syscalls must verify that
      user-supplied pointers reference caller-owned memory before dereferencing.
    - **Enforce anti-rollback** so a fixed trustlet cannot be replaced with the vulnerable one —
      see [Trust Issues: Exploiting TrustZone TEEs](trust-issues-exploiting-trustzone-tees.md).
    - **Harden the secure runtime** (ASLR, stack cookies, W^X enforcement) to raise the cost of
      both stages.

## References

- [Bits, Please! — QSEE privilege escalation and exploit (CVE-2015-6639)](http://bits-please.blogspot.com/2016/05/qsee-privilege-escalation-vulnerability.html)
- [Bits, Please! — TrustZone Kernel Privilege Escalation (CVE-2016-2431)](http://bits-please.blogspot.com/2016/06/trustzone-kernel-privilege-escalation.html)
- [NVD — CVE-2016-2431](https://nvd.nist.gov/vuln/detail/CVE-2016-2431)
- [NVD — CVE-2015-6639](https://nvd.nist.gov/vuln/detail/CVE-2015-6639)
