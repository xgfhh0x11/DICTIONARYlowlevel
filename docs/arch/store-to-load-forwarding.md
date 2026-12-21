# Store-to-Load Forwarding

> The out-of-order core forwards a pending store's value directly to a younger load from the store buffer before the store retires; mispredicted forwarding (or its bypass) is the basis of Spectre v4.

## Mechanism

!!! note
    In an out-of-order core, stores sit in a **store buffer** until they retire. To
    honour read-after-write dependencies without stalling, **every load searches
    older stores to the same address** before consulting cache/memory; on a match
    the store's value is **forwarded directly from the store buffer** before the
    store has committed. Because full address comparison is slow, the core uses a
    **memory-disambiguation predictor** and may forward on a partial address match,
    or speculatively bypass a store whose address is not yet resolved. When that
    prediction is wrong, the load transiently executes with stale data, which can
    then be leaked through a cache covert channel — this is Speculative Store
    Bypass (Spectre v4 / SSB, CVE-2018-3639).

## Walkthrough

The forwarding rule is "every load searches for older stores to the same address
before it consults memory." Spectre v4 exploits the case where the store address
is computed late, so a younger load speculatively reads the *old* value at that
location:

```c
// store address resolves late; load executes speculatively with stale data
*slow_ptr = secret_index;        // store, address not yet resolved
x = array[*slow_ptr];            // load may bypass the store, use OLD *slow_ptr
y = probe[x * 64];               // leak transient x via cache footprint
```

The mitigation is **Speculative Store Bypass Disable (SSBD)**, controlled by a bit
in the `IA32_SPEC_CTRL` MSR (Intel requires updated microcode to expose it; AMD
exposes it without microcode). Setting SSBD forces loads to be non-speculative
with respect to prior stores.

??? example "Cost"
    Enabling SSBD has been reported at roughly 2-8% overhead, hitting JIT-heavy
    software (JavaScript engines, eBPF) hardest.

## Mitigation

- **SSBD** via `IA32_SPEC_CTRL` (per-process via `prctl(PR_SET_SPECULATION_CTRL)`
  or globally) disables the speculative bypass.
- Avoiding secret-dependent addresses immediately after late-resolving stores in
  sandboxes (e.g. masking in JITs) reduces exploitable gadgets.

## References

- [Spectre V4: Store-Load Vulnerability (Cyberus Technology)](https://cyberus-technology.de/en/articles/intel-store-load-spectre-vulnerability/)
- [Speculative Store Bypass (CVE-2018-3639), Wikipedia](https://en.wikipedia.org/wiki/Speculative_Store_Bypass)
