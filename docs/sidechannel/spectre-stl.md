# Spectre-STL (Variant 4, CVE-2018-3639)

> Speculative Store Bypass: the memory-disambiguation predictor lets a load speculatively skip an older, address-unresolved store and forward a *stale* value, opening a transient read of data the store was about to overwrite.

## Mechanism

!!! note
    To extract instruction-level parallelism, a CPU does not want a load to wait
    on every older store whose address is still being computed. The **memory
    disambiguation predictor** guesses whether a load *aliases* (overlaps) any
    in-flight store. If it predicts "no alias," the load executes speculatively
    against memory and **bypasses store-to-load forwarding** from that pending
    store — reading the **old (stale) value** at the location instead of the
    value the store will write. When the store address finally resolves and the
    prediction was wrong, the pipeline rewinds the *architectural* result, but
    the transient load already used the stale value to steer subsequent
    speculative instructions. The invariant broken: software assumes a store
    that logically precedes a load is *observed* by that load. Under
    misprediction the load transiently sees pre-store memory, and a dependent
    access encodes that value into a microarchitectural side channel. This is a
    **Spectre-class** bug (transient window from a misprediction) but the
    predictor abused is store/load disambiguation, not a branch predictor — so
    branch-targeted defenses ([retpoline](../mitigation/retpoline.md), IBRS) do
    not address it.

## Walkthrough

Conceptually this is a [spectre](spectre.md)-style read primitive driven by a
store/load mispredict rather than a branch mispredict.

1. **Arrange overlapping store then load.** Write a value to a slot, then read
   the same slot through a slower-to-resolve address computation, so the
   disambiguation predictor is tempted to let the load go early.

??? example "Conceptual fragment"
    ```c
    // store whose address is still being resolved...
    *slow_ptr = trusted_value;        // older store, address resolves late
    // ...load that the predictor lets bypass the store:
    x = array[ *slow_ptr * stride ];  // may transiently use the STALE *slow_ptr
    ```

2. **Mistrain the predictor** so that, for the load, it predicts no aliasing and
   forwards the stale value rather than the just-stored one.

3. **Transient encode.** The dependent access (`array[stale * stride]`) brings an
   attacker-chosen cache line in based on the stale secret.

4. **Recover** with [flush-reload](flush-reload.md) or [prime-probe](prime-probe.md).

!!! warning
    The practical risk is strongest inside **language sandboxes / JITs** (e.g.
    JavaScript engines) where attacker code and security checks share an address
    space: a store that re-initializes or bounds-masks a value can be
    transiently bypassed, exposing data the check was meant to neutralize.

## Detection

No architectural trace. Variant 4 produces no distinct host log or EDR event;
the misprediction and rollback are invisible to software. Coarse perf-counter
monitoring of memory-ordering machine clears (`MACHINE_CLEARS.MEMORY_ORDERING`)
on a watched core can hint at heavy disambiguation churn, but it is not a
reliable detector. Defense is preventive.

## Mitigation

- **Speculative Store Bypass Disable (SSBD)**: microcode exposes a control via
  the **IA32_SPEC_CTRL** MSR (SSBD bit) that, when set, prevents the load from
  bypassing older stores. Exposed to the OS as `spec_store_bypass_disable`
  ([speculative-store-bypass-disable](../mitigation/speculative-store-bypass-disable.md)).
- Because SSBD costs performance, OSes typically apply it **selectively** (e.g.
  via `prctl`/`seccomp` per process) rather than globally; left off by default
  on many systems given the assessed risk.
- AMD provides an equivalent SSBD control; affected Arm cores expose
  per-architecture controls.
- Keep CPU microcode/firmware and OS mitigation packages current.

## References

- [Speculative Store Bypass — Wikipedia](https://en.wikipedia.org/wiki/Speculative_Store_Bypass)
- [Kernel Side-Channel Attack using Speculative Store Bypass — CVE-2018-3639 (Red Hat)](https://access.redhat.com/security/vulnerabilities/ssbd)
- [Spectre Side Channels — The Linux Kernel documentation](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
