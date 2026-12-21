# Battering RAM (DDR4 interposer, dynamic aliasing 2025)

> A ~$50 DDR4 interposer that stays invisible through boot-time trust checks, then switches on dynamic memory aliasing at runtime to replay/corrupt encrypted DRAM and break Intel SGX and AMD SEV-SNP.

## Mechanism

!!! note
    Scalable memory encryption on modern x86 (Intel TME/Scalable SGX, AMD
    SEV-SNP) trades **freshness** for capacity: to cover terabytes of DRAM it
    uses a single key with no per-write counter/MAC, so encryption is
    *deterministic and positional* — the same plaintext at the same physical
    address always yields the same ciphertext. That makes the ciphertext a
    **stable, replayable token**. Battering RAM weaponizes this with **dynamic
    aliasing**: a passive DDR4 interposer between CPU and DIMM uses analog
    switches to ground select row-address lines so that two distinct physical
    addresses map onto the *same* DRAM cell. Unlike BadRAM (a static, SPD-level
    aliasing trick), the aliasing here is **toggled at runtime** by a
    microcontroller: the board behaves as a normal DIMM during startup so it
    passes attestation/trust checks, then "turns malicious" and silently
    redirects protected addresses to attacker-controlled locations. With an
    address aliased, the attacker can capture a victim's ciphertext at one
    address and later *replay* it at the aliased address — defeating the
    confidentiality and integrity the TEE assumes, without any cryptographic
    freshness check to catch the replay.

## Walkthrough

The interposer is a custom PCB carrying a DDR4 connector and **two ADG902BRMZ
analog switches** driven by a **Raspberry Pi Pico**; total bill of materials
about **$47.62** (vs. >$100k for commercial interposers).

1. **Insert the interposer** between the DIMM and the socket. The switches sit on
   row-address lines; while open, the module behaves as an ordinary DIMM.

2. **Pass boot-time validation.** Aliasing stays off during startup, so platform
   trust checks and (on SEV-SNP) launch attestation succeed normally.

3. **Switch on aliasing at runtime.** The Pico closes the switches to ground the
   targeted address lines, making two physical addresses alias the same cell.

4. **Capture and replay ciphertext.** Because encryption is deterministic and
   positional, the attacker reads a victim ciphertext at one address and replays
   it through the alias — enabling the documented outcomes below.

??? example "Demonstrated outcomes"
    ```
    Intel Scalable SGX : arbitrary plaintext read AND write of enclave memory,
                         via a 5-step ciphertext capture-and-replay
    AMD SEV-SNP        : broken remote attestation — capture and replay the
                         launch measurement digest, then backdoor the VM
                         undetected through dynamic aliasing
    Root cause         : single-key, freshness-free (no counter/MAC) memory
                         encryption; same plaintext+address => same ciphertext
    ```

!!! warning
    This is a physical, supply-chain-style attack: it requires hands-on access to
    install an interposer on the memory bus. It is not remote. Intel and AMD
    acknowledged the findings (Feb 2025) but consider physical DRAM interposer
    attacks **out of scope** for their TEE threat models; both issued advisories
    around the September 30, 2025 disclosure.

## Mitigation

The structural fix is **cryptographic freshness**: per-line counters/MACs or
integrity trees (as in client/desktop SGX's earlier MEE) so a replayed
ciphertext fails verification — but this is exactly what scalable designs dropped
for capacity. Operationally: trusted/sealed hardware supply chain, tamper-evident
DIMM/socket seals, and not relying on SGX/SEV-SNP confidentiality against an
adversary with physical bus access.

## References

- [Battering RAM project site](https://batteringram.eu/)
- [Battering RAM: Low-Cost Interposer Attacks on Confidential Computing via Dynamic Memory Aliasing (paper PDF)](https://batteringram.eu/batteringram.pdf)
