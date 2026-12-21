# Systematic Ciphertext Side Channels on SEV-SNP (CVE-2021-46744, AMD-SB-1033)

> Deterministic memory encryption in AMD SEV(-SNP) lets a privileged host observe ciphertext changes at fixed guest physical addresses and infer secret-dependent plaintext, even with SNP integrity protection.

## Mechanism

!!! note "Bug class / invariant"
    AMD SEV encrypts guest memory with a tweakable, **address-dependent but
    deterministic** mode (the tweak is derived from the physical address, not a
    nonce/counter). The intended invariant is confidentiality: the host should
    learn nothing about guest plaintext. The flaw is that determinism means
    *the same plaintext at the same physical address always produces the same
    ciphertext*. A malicious hypervisor — which legitimately can read the
    encrypted DRAM pages of a guest — can therefore build a ciphertext-to-value
    dictionary and watch a fixed location for ciphertext transitions. SEV-SNP
    adds integrity (anti-rollback / write protection) but does **not** add
    freshness to the cipher, so the *read-side* ciphertext channel remains. When
    secret-dependent values (e.g. intermediate crypto state, register spills)
    land at observable addresses, the host recovers them.

## Walkthrough

High-level, from the S&P 2022 paper and AMD-SB-1033 (mitigations published):

1. The malicious host maps and periodically reads the victim guest's encrypted
   pages (a capability SEV's model grants the host).
2. It identifies addresses where secret-dependent plaintext is stored or spilled
   (constant-time code is *not* sufficient — the values still differ).
3. By correlating ciphertext blocks with known/forced plaintext (dictionary
   building) or by observing collisions/transitions, it infers plaintext bytes.
4. Repeated observation across a computation (e.g. a signature) leaks enough
   secret-dependent state to reconstruct keys.

??? example "Why constant-time isn't enough"
    Constant-time code removes timing and access-pattern variation, but the
    *data values* still differ and are encrypted deterministically, so the
    ciphertext itself becomes the side channel.

## Detection

- From inside the guest this channel is essentially invisible; detection focuses
  on the platform/operator trust model rather than runtime telemetry.
- Audit and attest the host/hypervisor stack — the attack presupposes a
  malicious or compromised host. Use SNP attestation to confirm the expected
  firmware/TCB version is in use.
- Monitor for hypervisor components performing unexpected, repeated reads of
  guest-owned encrypted pages.

## Mitigation

- Follow AMD's developer guidance (AMD-SB-1033 white paper): write
  ciphertext-side-channel-resistant code that avoids placing secret-dependent
  values at fixed, host-observable addresses (e.g. randomize/refresh secret
  storage, avoid long-lived secret-dependent memory residency).
- Keep SEV-SNP firmware/TCB current; apply CPU/firmware updates that AMD ships
  for the issue.
- Architecturally, this motivated moves toward nonce/freshness in memory
  encryption on later platforms — prefer hardware that does not use purely
  deterministic encryption for confidential workloads.

## References

- [A Systematic Look at Ciphertext Side Channels on AMD SEV-SNP (IEEE S&P 2022)](https://yinqian.org/papers/sp22b.pdf)
- [AMD-SB-1033 — Ciphertext Side Channels on AMD SEV](https://vulners.com/amd/AMD-SB-1033)
- [UzL-ITS sev-ciphertext-side-channels (artifact)](https://github.com/UzL-ITS/sev-ciphertext-side-channels)
