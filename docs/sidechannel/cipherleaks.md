# CipherLeaks (CVE-2020-12966)

> A ciphertext side channel against AMD SEV: because guest memory is encrypted deterministically per physical address, a privileged hypervisor reading the ciphertext of the VMSA can infer register-state changes and recover constant-time RSA/ECDSA keys.

## Mechanism

!!! note "Why deterministic memory encryption leaks register state"
    AMD SEV (including SEV-ES and SEV-SNP) encrypts guest DRAM with a tweakable
    block cipher in **XEX (XOR-Encrypt-XOR)** mode. The ciphertext of a 16-byte
    block is `c = ENC(m ⊕ T(Pm)) ⊕ T(Pm)`, where the tweak `T(Pm)` is derived
    only from the **system physical address** `Pm` of the block — there is **no
    nonce or freshness**. Consequently, "the same plaintext always has the same
    ciphertext in system physical address `Pm` during the lifetime of a guest
    VM." Two independent facts combine into the leak: (1) SEV does **not prevent
    the hypervisor from read-accessing the ciphertext** of encrypted guest
    memory, and (2) on every `VMEXIT` the guest's register file is encrypted and
    stored into the **VMSA (Virtual Machine Save Area)** page. Because the
    plaintext→ciphertext mapping is fixed per address, watching how the VMSA
    ciphertext changes across context switches reveals how the underlying
    register *plaintext* changed — a deterministic-encryption oracle on the
    guest's CPU state.

## Walkthrough

The attack proceeds in two regimes:

1. **Execution-state inference.** The hypervisor monitors VMSA ciphertext blocks
   corresponding to the instruction pointer / saved registers. Repeating
   ciphertext values mark when the guest re-enters the same function or hits the
   same control-flow point, letting the adversary locate and identify executing
   functions without any timing measurement.

2. **Plaintext recovery via a dictionary.** For a register whose plaintext takes
   a small known range, the adversary builds a **ciphertext→plaintext
   dictionary** by observing the VMSA ciphertext for each candidate value, then
   reads off secret register contents at later VMEXITs.

??? example "Breaking constant-time OpenSSL crypto"
    The paper recovers keys from *constant-time* implementations — which are
    immune to classic timing channels — because the leak is on the *value*, not
    the timing:

    - **RSA:** recovers the private exponent `d` with 100% accuracy using a
      ciphertext dictionary for plaintext values 0–31.
    - **ECDSA:** recovers the secret nonce `k` with 100% accuracy using the
      ciphertext for plaintext values 0 and 1 (a single leaked bit per step is
      enough to reconstruct `k`, and hence the long-term key).

!!! warning "Constant-time is not enough under SEV"
    CipherLeaks defeats constant-time code precisely because it observes
    register *values* through deterministic ciphertext, not execution time.
    Standard timing-side-channel hardening does not help.

## Mitigation

- **CVE-2020-12966 / AMD-SB-1013.** Disclosed to AMD with an embargo to
  August 10, 2021.
- AMD's fix is **VMSA register protection** (the VMSA is integrity/confidentiality
  protected from hypervisor ciphertext reads), available on **3rd Gen EPYC with
  SEV-SNP**.
- The broader ciphertext side channel on *general* guest data pages
  (deterministic per-address encryption) is not fully closed by VMSA protection
  alone; follow-on work (e.g. systematic ciphertext side channels on SEV-SNP)
  and software-side defenses address the residual exposure.

## References

- [CIPHERLEAKs project site](https://cipherleaks.com/)
- [CIPHERLEAKS: Breaking Constant-time Cryptography on AMD SEV via the Ciphertext Side Channel (USENIX Security '21)](https://www.usenix.org/conference/usenixsecurity21/presentation/li-mengyuan)
- [AMD Security Bulletin AMD-SB-1013](https://www.amd.com/en/corporate/product-security/bulletin/amd-sb-1013)
