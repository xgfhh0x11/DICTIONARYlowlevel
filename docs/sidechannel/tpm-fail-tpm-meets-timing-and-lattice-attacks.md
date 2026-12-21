# TPM-FAIL: TPM meets Timing and Lattice Attacks (CVE-2019-16863)

> Secret-dependent execution time in ECDSA scalar multiplication on Intel fTPM and STMicroelectronics ST33 TPMs leaks nonce bits, which lattice attacks combine to recover the 256-bit private key.

## Mechanism

!!! note "Bug class / invariant"
    A TPM is supposed to be a tamper-resistant key store whose signing
    operations reveal nothing about the private key. ECDSA signing computes a
    scalar multiplication `k·G` with a per-signature secret nonce `k`; the
    security invariant requires this to be **constant-time** with respect to `k`.
    The affected TPMs violate that: the duration of the scalar multiplication
    (and related modular operations) depends on the bit-length / leading bits of
    `k`. Each signature thus leaks a few bits of its nonce through timing. ECDSA
    is catastrophically fragile to nonce leakage — partial nonce bits across many
    signatures define a Hidden Number Problem instance that a lattice (LLL/BKZ)
    attack solves to recover the long-term private key.

## Walkthrough

High-level, from the TPM-FAIL paper / advisories (patched):

1. Request many ECDSA signatures from the TPM and measure each operation's
   execution time precisely (local, or even over a fast network in some setups).
2. From the timing, infer a small number of most-significant nonce bits per
   signature.
3. Encode the (signature, partial-nonce) pairs as a Hidden Number Problem.
4. Run a lattice reduction to recover the full private key from a few hundred to
   a few thousand biased signatures.

??? example "Reported impact"
    Intel fTPM key recovery in ~4–20 minutes locally; STMicroelectronics ST33
    affected (CVE-2019-16863); a VPN server's authentication key recovered
    remotely on a fast LAN in the paper's experiments.

## Detection

- Timing leakage is not visible in normal logs; treat affected TPM
  models/firmware as the detectable condition.
- Inventory TPMs: identify Intel fTPM firmware versions and STMicroelectronics
  ST33 parts predating the fix (before 2019-09-12).
- Watch for applications issuing very high volumes of ECDSA signing requests to
  a TPM with fine-grained timing — a possible harvesting pattern.

## Mitigation

- Apply firmware updates: Intel fTPM update (tracked CVE-2019-11090) and
  STMicroelectronics' corrected ST33 chip/firmware (CVE-2019-16863) implement
  constant-time scalar multiplication.
- Rotate any ECDSA keys generated/used on vulnerable TPMs, since prior
  signatures may already have leaked.
- Prefer signing schemes / implementations validated as constant-time; where
  possible add nonce hardening (e.g. deterministic ECDSA does not by itself
  fix a timing leak in the multiplication, so the constant-time fix is required).

## References

- [TPM-FAIL paper PDF](https://tpm.fail/tpmfail.pdf)
- [TPM.fail project site](https://tpm.fail/)
- [CVE-2019-16863 (Tenable)](https://www.tenable.com/cve/CVE-2019-16863)
