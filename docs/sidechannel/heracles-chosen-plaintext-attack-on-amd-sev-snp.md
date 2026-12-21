# Heracles: Chosen Plaintext Attack on AMD SEV-SNP

> A malicious hypervisor abuses deterministic XEX re-encryption during guest-page relocation to build a chosen-plaintext oracle that decrypts a confidential VM's memory.

## Mechanism

!!! note "Bug class: deterministic, address-tweaked memory encryption with no per-write freshness"
    AMD SEV-SNP encrypts all confidential-VM (CVM) DRAM so a malicious hypervisor cannot read guest plaintext. The boundary is the host/guest confidentiality wall. Memory is encrypted with **XEX mode**: the ciphertext is a deterministic function of the plaintext block and a **tweak derived from the physical address**. Same plaintext at the same address always yields the same ciphertext (no nonce / no per-write freshness), and the tweak only depends on *where* the block lives, not *when* it was written.

    Heracles makes three observations:

    1. The hypervisor can **move encrypted guest pages** in DRAM via the platform (PSP) APIs.
    2. Moving a page to a new physical address causes it to be **re-encrypted** under the new address's tweak.
    3. That re-encryption is **deterministic**.

    Together these let the hypervisor strip the address tweak: by relocating a victim block to an address whose tweak the attacker controls/knows, and comparing the result against ciphertexts of *known* plaintexts placed at the same address, the attacker builds a **chosen-plaintext / dictionary oracle (CPO)**. Deterministic encryption without freshness means equal plaintext yields equal ciphertext — that equality leaks the data.

## Walkthrough

??? example "High-level chosen-plaintext oracle (conceptual)"
    1. **Pick a probe address.** Choose a DRAM physical address `A` whose XEX tweak the attacker can characterize.
    2. **Build the dictionary.** For each candidate plaintext block value, get it encrypted at `A` (e.g. by inducing the guest, or via attacker-controlled CVM state) and record `ciphertext = Enc_tweak(A, plaintext)`.
    3. **Relocate the secret.** Use the hypervisor page-move API to move the victim's secret block to address `A`, triggering re-encryption under the same tweak.
    4. **Match.** Compare the relocated ciphertext to the dictionary; a hit reveals the block's plaintext at **block granularity**.
    5. **Refine to bytes.** Four additional primitives exploit the victim's own access patterns to narrow leakage to **byte granularity**.

    Demonstrated leaking kernel memory, cryptographic keys, user passwords, and enabling web-session hijacking. Presented at **ACM CCS 2025** (Schlüter, Wech, Shinde — ETH Zurich). Tracked as **CVE-2025-0033** (see AMD bulletin SB-3014).

## Detection

- **Host-side (from a trusted control plane):** anomalous, high-frequency use of SEV/PSP **page-move / swap APIs** targeting a single CVM's pages — legitimate workloads relocate pages far less aggressively.
- **Hypervisor audit logs:** repeated relocate-then-read cycles on the same guest physical frames.
- **Note:** the guest has no visibility into the attack (the hypervisor is the adversary); detection must live in firmware/attestation telemetry or a trusted orchestrator monitoring PSP command rates.

## Mitigation

!!! warning "Mitigated by disabling hypervisor-driven page movement"
    Reported to AMD Jan 2025; coordinated disclosure. AMD addressed it via the SEV-SNP firmware ABI.

- **PAGE_SWAP_DISABLE / restrict page movement:** AMD's **SEV-SNP ABI spec 1.58 (May 2025)** lets a guest policy forbid the hypervisor from relocating its pages. With no page movement, the attacker cannot re-encrypt under a chosen tweak and **cannot build the CPO** — at no direct CPU performance cost.
- **Trade-off:** cloud providers lose memory overcommit / defragmentation (page swapping, large-page coalescing) for those guests; an indirect cost.
- **Defense in depth:** attestation policies that pin VM type/firmware, and per-write freshness (nonce-based) memory encryption in future designs would remove the deterministic-oracle root cause.

## References

- [Heracles project page](https://heracles-attack.github.io/)
- [Heracles CCS 2025 paper (PDF)](https://heracles-attack.github.io/Heracles-CCS2025.pdf)
- [ACM CCS 2025 proceedings entry](https://dl.acm.org/doi/10.1145/3719027.3765209)
- [AMD Security Bulletin SB-3014 (August 2025)](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3014.html)
