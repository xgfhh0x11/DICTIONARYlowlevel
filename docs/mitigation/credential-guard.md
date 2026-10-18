# Credential Guard

> Windows Defender Credential Guard uses VBS to isolate LSA secrets (NTLM hashes, Kerberos TGTs) in a trustlet, so even SYSTEM-level malware cannot read them from normal memory.

## Mechanism

!!! note "Bug class / invariant"
    Credential theft (pass-the-hash, pass-the-ticket) relies on reading secrets out of
    LSASS process memory. Credential Guard breaks the invariant that **SYSTEM/admin can
    read all process memory** by moving the secret-handling code (the LSA) into an
    **isolated VBS trustlet** (LSAIso) that runs in Virtual Secure Mode. The normal-world
    LSASS holds only a proxy; the actual NTLM hashes and Kerberos TGTs live behind the
    hypervisor boundary. Because Virtualization-Based Security partitions memory with the
    hypervisor, even kernel-mode (ring 0) code in the normal world cannot read the isolated
    secrets — it can only request operations through a constrained interface.

## Walkthrough

High-level, conceptual (from Microsoft's public documentation):

1. VBS/HVCI is enabled; Credential Guard launches the isolated LSA (LSAIso) in VSM at boot.
2. Authentication secrets are stored and used inside the trustlet, not in normal LSASS memory.
3. An attacker gains SYSTEM and runs a credential dumper against LSASS.
4. The dump yields only proxy/encrypted blobs — the derived NTLM hashes / TGTs are not
   present in the normal-world address space.
5. Pass-the-hash/ticket reuse from dumped material fails because the usable secrets never
   left the isolated trustlet.

!!! warning
    Credential Guard protects **derived secrets at rest in memory**. It does not stop
    cleartext-credential phishing, key-logging, or attacks performed *as* the user while
    logged on; and it depends on the integrity of VBS/HVCI (see
    Windows Secure Kernel Mode VBS downgrade EoP).

## Detection

- Verify Credential Guard is running (LSAIso process present; System Information / event
  logs confirm VBS + Credential Guard active).
- EDR: LSASS memory-access attempts (handle opens with read rights) — still suspicious even
  when the dump is useless.
- Monitor for attempts to disable VBS/Credential Guard (registry/policy changes, downgrade attempts).

## Mitigation

- Enable Credential Guard (requires VBS); enforce via policy/MDM and verify post-boot.
- Enable [HVCI](hypervisor-protected-code-integrity.md)-backed
  [Virtualization-based security](virtualization-based-security.md) and keep secure-kernel
  components patched against downgrade.
- Combine with least-privilege, LSASS protection (RunAsPPL), and tiered admin to reduce
  exposure of cleartext credentials.

## References

- [Configure Credential Guard (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/)
- [How Credential Guard works (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/how-it-works)
