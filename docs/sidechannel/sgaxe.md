# SGAxe

> SGAxe extends CacheOut/L1D Eviction Sampling (CVE-2020-0549) to extract SGX sealing and attestation keys from Intel's production Quoting Enclave, forging valid attestation quotes and defeating remote attestation.

## Mechanism

SGAxe is not a new microarchitectural bug; it is a *weaponization* of CacheOut (L1D Eviction Sampling, CVE-2020-0549) against the one secret whose theft breaks the entire SGX trust model: the long-lived keys used for sealing and remote attestation. CacheOut gives the attacker *directed* leakage — the ability to evict a chosen line out of the L1 data cache so it transits the Line Fill Buffer (LFB), then transiently sample those in-flight bytes from a sibling/attacking context, even across the enclave boundary that L1TF/Foreshadow mitigations were supposed to seal.

!!! note
    The invariant SGAxe abuses is that **SGX's confidentiality guarantee is layered on top of microarchitectural buffers that SGX does not control**. SGX encrypts enclave memory in DRAM (via the MEE) and clears architectural state on enclave exit, but data *in flight* through the L1D/LFB is plaintext and is sampled by CacheOut. Because the same physical CPU runs Intel's own *Quoting Enclave* (QE) — which holds the private EPID/attestation key and computes the per-platform sealing key from a hardware root secret — an attacker who can repeatedly run CacheOut against the QE eventually reconstructs those secrets. Once the attestation key is known, the attacker can "sign arbitrary SGX attestation quotes which are then considered legitimate by Intel's Attestation Service," so a machine with *no* working enclave can impersonate a genuine one. Remote attestation, the property that lets a verifier trust an enclave it cannot see, collapses.

## Walkthrough

The attack chains a key-recovery primitive (CacheOut against the victim/architectural enclave) with the attestation forge.

1. **Recover the sealing key.** Run CacheOut against a victim enclave to read the platform sealing key as it transits the L1D/LFB. The sealing key is derived from a hardware-fused root secret and the enclave identity, so once recovered it lets the attacker decrypt anything that enclave sealed to disk.
2. **Target the Quoting Enclave.** Intel's QE unseals the provisioning/attestation (EPID) private key into enclave memory to sign quotes. Apply the same CacheOut sampling to the QE's working set to lift the attestation key.
3. **Forge a quote.** With the attestation private key in hand, construct an SGX `QUOTE` over an arbitrary `REPORT`/measurement of the attacker's choosing.
4. **Pass remote attestation.** Submit the forged quote; because it is signed with the genuine platform key, Intel's Attestation Service validates it. The attacker "masquerades as a genuine SGX enclave to a remote party, while offering little protection in reality."

??? example "Directed-leak primitive (conceptual — same shape as CacheOut)"
    ```c
    // 1. Evict the chosen secret line out of L1D so it drains via the LFB.
    evict_l1d_set(secret_line);

    // 2. Open a transient window (often inside a TSX region so the
    //    architectural fault is suppressed and the window stays tight).
    if (tsx_begin() == TSX_OK) {
        char v = *in_flight_secret;     // transient read of LFB-resident byte
        (void)probe[v * 4096];          // encode the byte into the cache
        tsx_end();
    }

    // 3. FLUSH+RELOAD decode: the probe line with a cache hit reveals v.
    for (int i = 0; i < 256; i++)
        if (time_load(&probe[i * 4096]) < HIT_THRESHOLD) leaked = i;
    ```
    Averaging over many evict/sample rounds reconstructs the QE's key material byte by byte.

See [../sidechannel/cacheout.md](cacheout.md) for the underlying L1D Eviction Sampling primitive and [../sidechannel/foreshadow-ng.md](foreshadow-ng.md) for the earlier L1TF-based SGX attestation break that SGAxe parallels.

## Detection

There is no in-enclave detection: by design an enclave cannot observe sibling microarchitectural sampling. Platform owners can only treat *the attestation guarantee itself* as the detection boundary — Intel's response is to revoke and re-issue keys (TCB recovery), so a verifier who enforces the latest TCB level will reject quotes signed under the vulnerable, now-untrusted key version.

## Mitigation

!!! warning
    Patching the CPU is necessary but not sufficient: any attestation key that *existed* on a vulnerable platform must be assumed compromised.

- **Microcode + buffer clearing.** Intel microcode for CVE-2020-0549 plus `VERW`/`MD_CLEAR` buffer overwrite and L1D flush on context/VM switch close the L1D-eviction leak (the same mitigations as CacheOut/MDS). Disabling SMT and TSX further narrows the window.
- **TCB recovery.** Intel performs a Trusted Computing Base recovery that *invalidates all previously issued attestation keys* and re-provisions new ones tied to the patched microcode version, so forged quotes signed with the old key are no longer accepted.

## References

- [SGAxe: How SGX Fails in Practice](https://sgaxe.com/files/SGAxe.pdf)
- [SGAxe project page](https://sgaxe.com/)
- [CacheOut: Leaking Data on Intel CPUs via Cache Evictions](https://cacheoutattack.com/)
- [Intel L1D Eviction Sampling / CVE-2020-0549 (INTEL-SA-00329)](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/l1d-eviction-sampling.html)
