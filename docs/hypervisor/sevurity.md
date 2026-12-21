# SEVurity

> AMD SEV/SEV-ES encrypts guest memory with an integrity-free, position-dependent XEX tweak whose tweak values repeat; by reverse-engineering that tweak and reusing existing ciphertext, a malicious host builds a fast "encryption oracle" and injects code into the VM without relying on detectable I/O manipulation.

## Mechanism

!!! warning "Integrity-free, reusable tweaks turn encryption into an oracle"
    SEV's memory encryption (a tweakable block cipher in an XEX-style mode) is
    meant to stop the host from reading or meaningfully altering guest RAM. Two
    properties undermine it:

    - **No integrity.** Ciphertext is not authenticated, so the host can splice
      and relocate ciphertext blocks and the CPU will still decrypt them.
    - **A weak, position-dependent tweak.** On the studied processors the XEX
      **tweak** is derived from the physical address in a way that is
      **periodic / reusable** — the same tweak recurs at predictable offsets.
      That means a plaintext/ciphertext pair learned at one location can be
      *replayed* to control the plaintext that decrypts at another location with
      the same tweak.

    SEVurity's insight is to **reverse-engineer the previously undocumented,
    "improved" XEX tweak** and then exploit tweak reuse to construct a
    **high-speed encryption oracle**: the attacker can cause chosen plaintext to
    appear at chosen guest addresses. Crucially this **no longer requires
    controlling guest I/O** (the noisy, easily-logged channel earlier attacks
    used), making the attack **stealthier**. The broken invariant is the same
    motto as the paper's title — *no security without integrity*.

## Walkthrough

High-level reconstruction from the 2020 IEEE S&P paper (Wilke, Wichelmann,
Morbitzer, Eisenbarth) and arXiv:2004.11071; conceptual only.

1. **Map the tweak.** By observing how identical plaintext blocks encrypt at
   different physical addresses, the authors recover the structure of AMD's
   address-derived XEX tweak and identify its periodicity (where tweaks repeat).
2. **Build the oracle.** Using known ciphertext blocks and the recovered tweak
   relationships, the host can synthesize the ciphertext that will decrypt to a
   desired plaintext at a target tweak position — a fast encryption oracle that
   needs no key.
3. **Inject without I/O.** Because the oracle works purely on resident
   ciphertext, code injection no longer depends on driving guest I/O, removing
   the most observable signal of prior SEV code-injection attacks.
4. **Reach SEV-ES.** The method is shown against SEV and the register-protecting
   SEV-ES.

??? example "AMD's noted hardening (representative)"
    AMD indicated that the **Zen 2** generation uses an **improved tweak
    generation** that is *no longer 4-byte periodic* and incorporates **fresh
    per-boot randomness**, which significantly complicates the tweak-reuse step
    the attack relies on.

## Detection

- **Loss of the I/O tell.** The paper's own point is that SEVurity is *harder*
  to detect than predecessors precisely because it avoids guest-I/O
  manipulation — so I/O-anomaly monitoring that caught earlier SEV attacks does
  not fire here.
- **Ciphertext-pattern monitoring is limited.** In the SEV threat model the host
  is the adversary, so trustworthy detection must come from hardware/attestation
  rather than the hypervisor; runtime integrity violations are observable only
  as their effects (unexpected guest code/state changes).
- **Guest self-integrity checks** on critical executable pages can surface
  tampering after the fact.

## Mitigation

- **Per-boot, non-periodic tweaks.** The immediate hardening (Zen 2's improved
  tweak generation with fresh randomness and no short period) breaks the tweak-
  reuse oracle.
- **Adopt integrity-protected SEV-SNP.** SNP's reverse-map table and page
  validation prevent the host from freely splicing/relocating ciphertext — the
  architectural answer to "no security without integrity," shared with
  [severity-code-injection-attacks-against-encrypted-vms.md](severity-code-injection-attacks-against-encrypted-vms.md)
  and [tlb-poisoning-attacks-on-amd-sev.md](tlb-poisoning-attacks-on-amd-sev.md).
- **Do not treat encryption-only modes as isolation.** SEV/SEV-ES without
  integrity should not be relied on against an untrusted host; related residual
  ciphertext leakage on SNP is covered by the systematic ciphertext
  side-channels on SEV-SNP work.

## References

- [arXiv:2004.11071 — SEVurity: No Security Without Integrity](https://arxiv.org/pdf/2004.11071)
- [SEVurity paper site (PDF)](https://uzl-its.github.io/SEVurity/SEVurity-paper.pdf)
- [IEEE Xplore — SEVurity (IEEE S&P 2020)](https://ieeexplore.ieee.org/document/9152717/)
