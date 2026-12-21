# RIDL/CacheOut Variant - Fill Buffer Stale Data

> A residual MDS leak (INTEL-SA-00329) in which stale data — including Vector Register Sampling (VRS, CVE-2020-0548) bytes — survives in the fill buffers even after the original MDS buffer-clearing mitigations.

## Mechanism

The first wave of MDS mitigations (microcode + `VERW`/`MD_CLEAR`) was supposed to scrub the line-fill buffers on every domain transition so no stale bytes remained to be sampled. INTEL-SA-00329 disclosed two ways that assumption fails on affected cores.

!!! note
    The broken invariant: "after the OS runs `VERW`, the affected buffers contain no recoverable cross-domain data." In these variants, **data is (re)deposited into or recovered from the fill buffers in a way the clearing step does not cover**, so an MDS- or TAA-style faulting/asynchronous-abort load can still forward those stale bytes into a transient window — re-enabling RIDL/CacheOut-style leakage on patched machines until microcode is updated.

Two related issues live under this advisory:

- **Vector Register Sampling — VRS (CVE-2020-0548).** Under narrow conditions, partial results of *vector* operations executed after a period of vector inactivity can be inferred. Conceptually, stale vector data can propagate into unused portions of the store/fill buffers and then be sampled with MDS/TAA-style techniques. Intel rates it low severity (CVSS ~2.8) because of the restrictive conditions required.
- **L1D Eviction Sampling — L1DES (CVE-2020-0549),** the CacheOut primitive: bytes evicted from L1D transit the line-fill buffer and can be sampled, and crucially this path was *not* sealed by the original MDS `VERW` clearing — making CacheOut a directed leak (the attacker first evicts the chosen line) on otherwise-mitigated cores.

Together they show MDS mitigation was incomplete: the fill buffer could still hold or receive stale data (vector remnants, freshly evicted L1D lines) that the earlier `VERW` overwrite did not eliminate.

## Walkthrough

High-level, from the public Intel advisory and CacheOut writeup:

1. **Cause the secret to enter the fill buffer.** For L1DES, evict a chosen L1D line (cache contention) so it drains through the LFB; for VRS, rely on vector activity after inactivity leaving partial vector data in the buffer.
2. **Open a transient window.** Issue a faulting load or trigger a TSX asynchronous abort (TAA), so the architectural fault/abort is delayed or suppressed.
3. **Forward the stale byte.** In the window, the residual fill-buffer byte is transiently forwarded to dependent instructions even though earlier mitigations were expected to have cleared it.
4. **Encode + decode.** Use the leaked byte to index a `FLUSH+RELOAD` probe array, then time-decode which line is cached to recover the byte.
5. **Repeat / direct.** For CacheOut, target lines one at a time to sweep the whole L1D across SMT siblings, processes, VMs, the user/kernel boundary, and SGX.

??? example "Directed leak skeleton (conceptual)"
    ```c
    evict_l1d_line(secret_line);     // push chosen line through the LFB
    if (tsx_begin() == TSX_OK) {     // TAA suppresses the architectural fault
        char v = *faulting_ptr;      // transient: forwards residual LFB byte
        (void)probe[v * 4096];       // encode into cache
        tsx_end();
    }                                // decode probe[] via FLUSH+RELOAD
    ```

## Detection

- From the victim: largely unobservable. Host-side, watch for unprivileged workloads combining eviction-set construction, very high TSX-abort rates, and tight `rdtscp` timing loops over a 256-stride probe buffer.
- Performance counters: spikes in TSX aborts (`tx_abort`), machine clears, and memory-ordering assists alongside heavy `clflush` use are weak heuristic signals of MDS/TAA-style probing.

## Mitigation

- **Updated Intel microcode (INTEL-SA-00329).** Strengthens `MD_CLEAR`/`VERW` so it also overwrites residual vector data and closes the L1D-eviction path; pair with OS updates that issue the clear on domain transitions.
- **L1D flush** on context/VM switch for L1DES exposure; **disable TSX** to remove the TAA abort window; **disable SMT** to stop cross-thread fill-buffer sharing.
- For SGX, perform **TCB recovery** so old attestation keys are invalidated after patching.

## References

- [Intel: Vector Register Sampling / CVE-2020-0548 (INTEL-SA-00329)](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/vector-register-sampling.html)
- [Intel: L1D Eviction Sampling / CVE-2020-0549 (INTEL-SA-00329)](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/l1d-eviction-sampling.html)
- [Intel Security Advisory INTEL-SA-00329](https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00329.html)
