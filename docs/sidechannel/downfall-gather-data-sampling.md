# Downfall / Gather Data Sampling (CVE-2022-40982)
> Intel AVX `gather` instructions transiently expose stale SIMD register-file data across SGX, process, and thread boundaries.

## Mechanism

!!! note "Bug class: speculative forwarding of unrelated SIMD register state"
    The x86 `gather` family (e.g. `vpgatherdd`, `vgatherqps`) is a complex,
    micro-coded vector load that collects scattered elements into a destination
    vector register. To accelerate this, affected Intel cores temporally forward
    data from an internal SIMD register-file buffer. **Downfall** (a.k.a. **Gather
    Data Sampling, GDS**) shows that during transient (speculative) execution the
    `gather` operation can forward *stale* values that belong to a different
    security context — data left behind by another thread, process, or even an
    SGX enclave that previously used the same physical vector registers.

    The architectural result of `gather` is eventually correct, but the
    *transient* result is observable through a classic cache covert channel
    before the machine squashes the misspeculation. The invariant that is broken
    is **domain isolation of the vector register file**: the gather data path
    does not respect the boundary between the victim's and the attacker's
    security domain. A dual technique, **Gather Value Injection (GVI)**, combines
    GDS with Load Value Injection-style forwarding to influence a victim's
    transient computation.

    Affected parts: Intel Core families from the 6th generation (Skylake) through
    the 11th generation (Tiger Lake), tracked as **CVE-2022-40982** /
    **INTEL-SA-00828**. Discovered by Daniel Moghimi (USENIX Security 2023).

## Walkthrough

High-level, conceptual reproduction as described in the public paper and
`downfall.page`. No working exploit, gadget chain, or offsets are given here.

??? example "Conceptual data-sampling loop"
    1. **Co-locate** with the victim on the same physical core (SMT sibling or
       time-sliced context switch) so the SIMD register file is shared.
    2. The victim performs SIMD work — e.g. an AES round or a memcpy that the
       library vectorizes — leaving secret bytes in the vector register file.
    3. The attacker issues a `gather` under conditions that trigger transient
       forwarding, so the destination vector register transiently holds *stale*
       bytes rather than the architecturally-correct gathered data.
    4. The stale bytes index a flush-and-reload probe array:

        ```text
        gather  ymmX  <-- transiently sampled stale lane
        movzx   eax,  <byte from ymmX>
        mov     bl, [probe + eax*CACHE_LINE]   # transient encode
        ```

    5. After the transient window collapses, the attacker times the probe array
       (see ../sidechannel/flush-reload.md) to recover which line was touched,
       reconstructing the leaked byte. Iterating over lanes and re-running
       recovers keys, including from across the SGX boundary.

!!! warning
    Because gather forwards whatever happens to be in the buffer, the attacker
    cannot choose *which* victim secret appears — leakage is statistical and
    requires many samples and alignment/grooming, mirroring MDS-class sampling.

## Detection

- **Hardware performance counters (HPC):** Downfall PoCs execute `gather`
  instructions and flush+reload probes at very high rates. Watch for anomalous
  rates of vector-gather retirement, cache-miss bursts
  (`MEM_LOAD_RETIRED.L3_MISS`), and machine-clears, especially from
  non-numeric/untrusted processes.
- **Behavioral telemetry:** tight loops combining `clflush`/`gather`/`rdtscp`
  are uncommon in normal application code; EDR can flag binaries that pin to a
  core and busy-spin on timing primitives.
- **No signature-based AV detection** exists for the leakage itself; it looks
  like benign math. Detection is anomaly/telemetry based.
- **SGX:** attestation and microcode-version reporting can reveal hosts that
  have not applied the GDS microcode, which is the real risk indicator.

## Mitigation

- **Microcode (primary fix):** Intel shipped a microcode update that adds a lock
  preventing `gather` from forwarding transient data; it serializes gather and
  blocks subsequent execution from observing speculative gather output. Exposed
  via the **GDS_MITG** control (default-on after the update). Verify
  `gather_data_sampling` status in `/sys/devices/system/cpu/vulnerabilities/`.
- **Performance trade-off:** the mitigation can impose substantial overhead on
  gather-heavy (HPC/AVX) workloads — up to ~50% in worst cases — so weigh
  disabling only where the platform is fully trusted.
- **Defense in depth:** disable SMT for highly sensitive multi-tenant cores,
  keep BIOS/microcode current, and rely on the same scheduling/affinity hygiene
  used for MDS (see ../sidechannel/microarchitectural-data-sampling.md and
  ../sidechannel/l1d-cache-flush.md).
- **Locked microcode:** Intel made GDS_MITG lockable so a hypervisor can prevent
  a guest from turning the mitigation off.

## References

- [Downfall project page (downfall.page)](https://downfall.page/)
- [Downfall: Exploiting Speculative Data Gathering — Moghimi, USENIX Security 2023 (PDF)](https://www.usenix.org/system/files/usenixsecurity23-moghimi.pdf)
- [USENIX presentation page](https://www.usenix.org/conference/usenixsecurity23/presentation/moghimi)
- [Intel advisory INTEL-SA-00828 / Gather Data Sampling guidance](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/gather-data-sampling.html)
- [Wikipedia: Downfall (security vulnerability)](https://en.wikipedia.org/wiki/Downfall_(security_vulnerability))
