# Spectre Variant 1 (Bounds Check Bypass) on Arm

> Arm cores with speculative execution mispredict a bounds-check branch and transiently load out-of-bounds data, leaving a cache trace that leaks secrets — addressable with a data-dependent speculation barrier.

## Mechanism

!!! note "Bug class: conditional-branch misprediction lets a load bypass its own bounds check"
    Spectre Variant 1 (CVE-2017-5753, "bounds check bypass") is architecture-agnostic; Arm publishes its own guidance because the fix uses Arm-specific instructions. The canonical pattern is a length-guarded array access:

    ```c
    if (untrusted_index < array1_size)        // conditional branch
        y = array2[ array1[untrusted_index] * L ];  // dependent loads
    ```

    The branch predictor, mistrained to expect the bound to hold, lets the core **speculatively execute the body even when `untrusted_index >= array1_size`**. During that transient window the core reads `array1[untrusted_index]` out of bounds and uses the secret byte to index `array2`, pulling a secret-dependent line into the cache. When the misprediction is resolved the architectural result is discarded — but the **cache state persists**. A timing side channel over `array2` then recovers the secret.

    The invariant broken is that **a bounds check must gate the access it protects**. Under speculation the access runs *before* the check is resolved, so the check no longer protects anything in the transient domain.

## Walkthrough

??? example "High-level conceptual reproduction (Arm whitepaper, CVE-2017-5753)"
    Per Arm's public whitepaper "Cache Speculation Side-channels" / addressing Spectre-v1 in software:

    1. Repeatedly call the guarded code with in-bounds indices to **train the conditional branch predictor** to take the "in-bounds" path.
    2. Evict `array1_size` (or otherwise delay its resolution) so the branch is resolved slowly and speculation runs long.
    3. Call once with a malicious out-of-bounds index; the core speculatively loads the secret and uses it as an index into the probe array.
    4. **Time** accesses across the probe array to find the cached line and infer the leaked byte.

    Arm notes that plain source-level changes are insufficient; a barrier or data-dependent mask is required. No turnkey exploit is reproduced here.

## Detection

!!! warning "Spectre-v1 leaves almost no architectural footprint — focus on the channel and the code"
    - **Cache side-channel behavior:** tight Flush+Reload / probe-and-time loops over a strided buffer, repeated cache evictions of a single guard variable (see flush-reload, prime-probe).
    - **Branch-mistraining loops:** long runs of in-bounds calls followed by a single out-of-bounds index; on Arm, branch-mispredict performance counters can surface anomalous mispredict density.
    - **Static signal:** bounds-checked loads compiled without `CSDB`/masking are the durable risk indicator; scanning binaries for unmitigated gadgets is more reliable than runtime detection.

## Mitigation

!!! note "Data-dependent speculation barrier (CSDB) plus conditional masking"
    - **`CSDB` barrier with conditional-select masking:** Arm's recommended construction combines a conditional select/move that produces an all-zero or all-ones mask depending on the bounds condition with a `CSDB` (and `DSB`/`ISB` where appropriate) so the speculatively-loaded value cannot influence subsequent addresses. This is the core of the `__builtin_load_no_speculate` / speculation-barrier intrinsic.
    - **Compiler support:** use a Spectre-v1-aware toolchain that emits these barriers/masks at vulnerable bounds-checked loads rather than relying on hand-written assembly.
    - **Index masking:** clamp the index to the array bound (`index &= mask`) so an out-of-bounds value is forced in-range even speculatively.
    - **Reduce gadgets:** avoid secret-dependent memory indexing in security-critical paths; keep secrets in constant-time code.
    - Applies broadly across speculating Arm Cortex-A cores; consult Arm's per-core security bulletin for exact affected parts.

## References

- [Arm Whitepaper: Addressing Spectre Variant 1 (CVE-2017-5753) in Software](https://documentation-service.arm.com/static/6227498d8804d00769e9b32f)
- [Arm CPU Security Bulletin: Spectre/Meltdown](https://developer.arm.com/documentation/110280/3-0/)
