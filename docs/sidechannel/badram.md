# BadRAM (CVE-2024-21944)

> A ~$10 interposer reprograms a DIMM's SPD chip to lie about its size, creating physical-address aliases that let an attacker with brief physical access bypass AMD SEV-SNP's access control and break its confidentiality, integrity, and attestation guarantees.

## Mechanism

!!! note "Why it works"
    Every DDR4/DDR5 module carries a small **Serial Presence Detect (SPD)** EEPROM that
    tells the BIOS/memory controller the module's geometry — ranks, banks, rows, columns,
    and total capacity. The CPU **trusts** this metadata to decide how many address bits to
    drive onto the DIMM. SEV-SNP's whole integrity story rests on the **Reverse Map Table
    (RMP)**, which binds each physical page to a single owner and is indexed by physical
    address.

    BadRAM tampers with the SPD so the module **reports more capacity than it physically
    has** — adding (at least) one extra addressing bit. The memory controller now drives an
    address bit the DRAM ignores, so two *different* CPU physical addresses land on the
    **same physical DRAM cell**: an **alias** (a "ghost" address). The RMP, the encryption,
    and SEV-SNP's access checks all reason about the CPU-visible address — but the ghost
    address is an unguarded second door to the same bytes. Through it the attacker can read
    or write protected guest memory, and because SEV-SNP uses deterministic (tweaked but
    static) encryption, they can **corrupt and replay ciphertext** so stale data decrypts
    back to its original plaintext. Chaining these, the authors fully **forge a remote
    attestation report**, defeating SEV-SNP's last line of defense.

## Walkthrough

The attack needs brief physical access to the DIMM (or to its SPD bus), then is entirely
software-driven from inside the malicious hypervisor.

1. **Check whether the SPD is locked.** On Linux, probe the SMBus for the SPD EEPROM:

   ```bash
   sudo modprobe i2c-dev
   sudo i2cdetect -l          # find the SMBus adapter
   sudo i2cdetect -y <bus>    # SPD EEPROMs answer at 0x50-0x57
   ```

   If the SPD is writable, the platform is exposed; locked SPDs resist the cheap attack.

2. **Reprogram the SPD with the interposer.** A ~$10 rig drives the SPD's I2C bus to write
   a falsified geometry that adds an extra address bit (doubling the apparent size):

   ```text
   Raspberry Pi Pico (RP2040)   ~$5   -- bit-bangs the SPD I2C bus
   DDR4/DDR5 socket / connector  ~$1-5 -- taps the SPD pins
   9V supply                     ~$2   -- to unlock write-protected SPDs
   ```

3. **Boot and locate aliases.** With the inflated geometry, the OS/hypervisor sees more
   physical address space than exists. The attacker scans for address pairs that read/write
   the same underlying cell — these are the ghost aliases.

4. **Bypass SEV-SNP via the alias.** Using the ghost address, access a guest page the RMP
   believes is protected: modify RMP-governed mappings, and corrupt/replay ciphertext so
   the deterministic encryption decrypts stale data to its original value — culminating in
   a forged attestation that hides an injected backdoor.

??? example "Scope confirmed by the disclosure"
    ```text
    Vulnerability:  CVE-2024-21944  /  AMD-SB-3015   (CVSS 5.3, improper SPD input validation)
    Target TEE:     AMD SEV-SNP
    Affected:       AMD 3rd and 4th Gen EPYC processors (received ALIAS_CHECK firmware)
    Memory:         DDR4 and DDR5 modules with unlockable / writable SPD chips
    Disclosed to AMD: 26 Feb 2024
    Paper:          "BadRAM: Practical Memory Aliasing Attacks on Trusted Execution
                     Environments", IEEE S&P 2025
    ```

!!! warning "Threat model"
    BadRAM assumes a powerful but realistic attacker for confidential computing: a
    **malicious cloud operator / insider** with physical access to the server (the exact
    party SEV-SNP is meant to defend the guest against). It is not a remote-only attack;
    it needs access to the DIMM's SPD bus at least once.

## Detection

After the AMD firmware fix, the memory controller performs **alias checking at boot
(ALIAS_CHECK)**: it validates the SPD-declared geometry against the silicon and refuses to
trust DIMMs whose addressing claims produce aliases. On the defender side, verifying SPD
write-protection status (e.g., `decode-dimms`, Chipsec) reveals whether a platform is even
attackable.

## Mitigation

- **Apply AMD/OEM firmware updates** that treat SPD metadata as untrusted and run boot-time
  memory **alias checking**.
- **Use DIMMs with permanently write-locked SPD** so the cheap interposer cannot rewrite
  geometry.
- Longer term, TEEs with **cryptographic memory integrity and freshness** (Merkle-tree /
  counter-mode protection, as in classic Intel SGX) largely neutralize aliasing because a
  ghost-address write fails integrity verification rather than silently succeeding.

## References

- [BadRAM project site (badram.eu)](https://badram.eu/)
- [BadRAM paper PDF](https://badram.eu/badram.pdf)
- [AMD Security Bulletin AMD-SB-3015](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3015.html)
- [Eclypsium analysis: AMD BadRAM](https://eclypsium.com/blog/amd-badram/)
