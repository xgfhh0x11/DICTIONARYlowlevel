# WireTap (DDR4 interposer SGX, 2025)

> A physical memory-bus interposer attack that passively captures Intel SGX's deterministic DDR4 ciphertext and, by building ciphertext↔plaintext dictionaries, recovers the Quoting Enclave's ECDSA attestation key — breaking SGX remote attestation.

## Mechanism

!!! note "Bug class / invariant"
    Intel SGX protects enclave memory in DRAM with a memory encryption engine
    that, on the affected platforms, is **deterministic** (AES-XTS keyed by
    physical address): identical plaintext at the same physical address always
    yields identical ciphertext. The confidentiality invariant assumes an
    attacker observing the encrypted memory bus learns nothing useful. WireTap
    breaks this by placing a passive hardware interposer between the CPU and a
    DDR4 DIMM to record ciphertext traffic. Determinism turns observed ciphertext
    into a stable fingerprint of plaintext, so the attacker builds
    ciphertext-to-value dictionaries and recovers secret-dependent values —
    including an ECDSA nonce — leading to the long-term attestation signing key.
    With that key, an attacker can forge SGX attestations.

## Walkthrough

High-level, from the WireTap/TEE.fail disclosure (2025):

1. Down-clock the DIMM (modify SPD) to a lower DDR4 speed so a modest logic
   analyzer can sample the bus; insert a passive interposer on the memory bus.
2. Record ciphertext for chosen physical addresses while the target enclave runs.
3. Exploit deterministic encryption to map ciphertext blocks back to plaintext
   (dictionary building from known/forced values).
4. Recover the ECDSA nonce used by the Quoting Enclave's signature, then derive
   the private attestation key — enabling impersonation of genuine SGX hardware.

??? example "Cost / scope note"
    The reported setup cost ~$1,000 (logic analyzer included); the follow-on
    TEE.fail work extended memory-bus interposition to DDR5 and Intel TDX.

## Detection

- Passive bus interposition leaves little software-visible trace; detection is
  physical and attestation-policy focused.
- Use chassis/DIMM tamper detection, tamper-evident seals, and physical access
  controls; treat unexpected DIMM SPD/timing changes (down-clocking) as
  suspicious.
- At the verifier, monitor for attestation anomalies (unexpected platform
  populations, key reuse) that could indicate forged quotes.

## Mitigation

- Physically protect confidential-computing hosts; assume deterministic memory
  encryption is broken against an attacker with bus access.
- Apply Intel's guidance/updates; rotate/revoke attestation keys believed
  exposed and tighten attestation verification policies.
- Prefer platforms with non-deterministic (nonce/counter-based) memory
  encryption for workloads facing physical adversaries; constant-time code does
  not help since the value itself is the leak.

## References

- [TEE.fail / WireTap project site](https://tee.fail/)
- [The Hacker News — WireTap extracts Intel SGX ECDSA key via DDR4 interposer](https://thehackernews.com/2025/10/new-wiretap-attack-extracts-intel-sgx.html)
- [eSecurityPlanet — WireTap Attack Exposes Intel SGX DDR4 Weakness](https://www.esecurityplanet.com/news/wiretap-exploit-intel-sgx-security/)
