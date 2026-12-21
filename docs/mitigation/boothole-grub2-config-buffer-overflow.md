# BootHole: GRUB2 config buffer overflow (CVE-2020-10713)

> An unsigned `grub.cfg` overflows GRUB2's flex-generated parser buffer, giving boot-time code execution that defeats UEFI Secure Boot.

## Mechanism

!!! note
    Secure Boot's trust chain verifies the *signed* GRUB2 binary (and its shim),
    but it does **not** verify `grub.cfg` — the text configuration file GRUB
    reads at runtime from the EFI System Partition. The implicit invariant is
    that a verified, immutable bootloader can safely consume an attacker-mutable
    config because the config is "just data." BootHole breaks that invariant: a
    memory-safety bug in the config *parser* turns data into code.

    GRUB tokenizes `grub.cfg` with a **flex**-generated lexer. The flex macro
    `YY_DO_BEFORE_ACTION` is supposed to detect an oversized token and abort via
    `YY_FATAL_ERROR()`. In GRUB2, however, `YY_FATAL_ERROR` was wired to a
    routine that merely *prints* an error and **returns** instead of halting.
    Execution therefore falls through to `yy_flex_strncpy()`, which copies the
    over-length token into an undersized heap buffer — a heap buffer overflow
    that corrupts adjacent parser structures. Because GRUB runs before the OS
    and before ExitBootServices, controlling this overflow yields arbitrary
    code execution inside the trusted boot environment, persisting a bootkit
    underneath the OS and below most endpoint defenses.

## Walkthrough

The attacker needs administrative/root rights to write the EFI System Partition
(or physical access). The payload is a crafted token longer than the parser's
buffer.

```sh
# Locate the GRUB config on the ESP (Linux example)
$ sudo mount | grep -i efi
/dev/sda1 on /boot/efi type vfat (rw,relatime,...)
$ ls /boot/efi/EFI/*/grub.cfg
/boot/efi/EFI/ubuntu/grub.cfg
```

A minimal trigger appends a token that exceeds the lexer's fixed buffer:

```sh
# Conceptual PoC: a single absurdly long token in grub.cfg overruns the
# flex token buffer instead of being rejected.
$ python3 -c 'print("set x=" + "A"*0x10000)' | sudo tee -a /boot/efi/EFI/ubuntu/grub.cfg
```

On a vulnerable GRUB2, parsing this line does **not** stop at the size check:

!!! warning
    The bug is that the fatal-error path returns. Expected (safe) behavior is an
    immediate abort; observed (vulnerable) behavior is `yy_flex_strncpy()`
    copying past the buffer and corrupting the heap. A reliable exploit shapes
    the heap and overwrites parser state to redirect control flow.

```text
# Vulnerable build: prints the error, then continues into the copy -> corruption
error: ... token too large ...
# (parser keeps running; heap state corrupted)
```

Because the signed GRUB binary is unchanged, Secure Boot still launches it — the
malicious config is consumed *after* verification, so the signature check passes.

??? example "Why patching is awkward (the revocation problem)"
    Fixing the code is not enough: every previously *signed* vulnerable GRUB
    binary remains valid under Secure Boot and can be re-introduced. Full
    remediation required updating the UEFI **dbx** (forbidden-signature
    database) to revoke vulnerable bootloaders, which risked bricking systems if
    dbx updates and new shims/bootloaders were not deployed in lockstep.

## Detection

- Integrity-monitor `grub.cfg` on the ESP for unexpected modifications and
  for abnormally long tokens / lines.
- Audit UEFI **dbx** contents; ensure vulnerable GRUB/shim hashes are revoked.
- Measured Boot: a mutated boot path changes PCR values, so TPM-based remote
  attestation detects the tampered configuration even when Secure Boot is bypassed.

## Mitigation

- Apply patched GRUB2 that aborts on oversized tokens and hardens the parser.
- Deploy updated, re-signed shims/bootloaders **and** push the corresponding
  **dbx** revocations together to prevent rollback to vulnerable signed binaries.
- Use Measured Boot / TPM attestation as a defense-in-depth signal independent
  of Secure Boot signature checking.

## References

- [Eclypsium — "There's a Hole in the Boot" (BootHole, CVE-2020-10713)](https://eclypsium.com/blog/theres-a-hole-in-the-boot/)
- [NVD — CVE-2020-10713](https://nvd.nist.gov/vuln/detail/CVE-2020-10713)
