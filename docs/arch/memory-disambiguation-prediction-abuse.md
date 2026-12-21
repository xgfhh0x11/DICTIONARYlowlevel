# Memory Disambiguation Prediction Abuse (Spectre v4 / Speculative Store Bypass)

> Tricking the CPU's memory-disambiguation predictor into letting a load speculatively read *stale* data past an as-yet-unresolved store, then exfiltrating it through a cache covert channel.

## Mechanism

!!! note
    Out-of-order cores want to execute loads as early as possible. When a load
    follows a store whose address is not yet computed, the memory-disambiguation
    predictor guesses whether they alias. If it predicts *no overlap*, the load is
    allowed to bypass the store and read whatever value is currently in memory or
    forwarded from an older store — i.e. **stale** data. If the prediction is wrong
    (they did alias), the pipeline later squashes the load and re-executes it with
    the correct value. The architectural result is always correct, but the
    transient window during which the load consumed stale data can be observed
    microarchitecturally.

Speculative Store Bypass (CVE-2018-3639, "Variant 4"), disclosed by Jann Horn
(Google Project Zero) and Ken Johnson (MSRC), abuses this. An attacker arranges a
store that overwrites a pointer/index with a safe value, immediately followed by a
dependent load. If the predictor lets the load bypass the store, the load uses the
*old* (attacker-favorable) value, accesses out-of-bounds or sensitive data, and
the result is funneled into a Flush+Reload / Prime+Probe cache channel before the
squash. It is most dangerous inside sandboxed JITs (JavaScript) where the
attacker controls surrounding code. The class affects Intel, AMD, ARM, and IBM
POWER cores that implement store-bypass prediction.

## Walkthrough

Conceptual gadget (the speculative read happens before the store resolves):

```c
// arr8[idx] is a pointer the sandbox just sanitized via the store below.
// The store's address depends on a slow computation, so it resolves late.
*slow_addr_ptr = safe_value;          // STORE (address resolves late)
uint8_t v = secret_array[arr8[idx]];  // LOAD bypasses store -> reads stale idx
tmp = probe[v * 4096];                // leak v into the cache channel
```

Mitigation is enumerated and toggled through architectural MSRs/CPUID on x86:

```text
CPUID feature bits  : IA32_ARCH_CAPABILITIES, SSBD support advertised via CPUID
Control MSR         : IA32_SPEC_CTRL, bit 2 = SSBD (Speculative Store Bypass Disable)
                      writing SSBD=1 disables the store-bypass speculation
```

Linux exposes this as a per-thread opt-in and a boot knob:

```bash
# Boot-time policy
#   cat /proc/cmdline | tr ' ' '\n' | grep spec_store_bypass_disable
#   options: on | off | auto | prctl | seccomp
spec_store_bypass_disable=prctl

# Per-process control at runtime
#   prctl(PR_SET_SPECULATION_CTRL, PR_SPEC_STORE_BYPASS, PR_SPEC_DISABLE, 0, 0)
cat /sys/devices/system/cpu/vulnerabilities/spec_store_bypass
# e.g. "Mitigation: Speculative Store Bypass disabled via prctl"
```

## Detection

There is no clean architectural signature; the leak is transient. Defenders rely
on knowing the mitigation state via
`/sys/devices/system/cpu/vulnerabilities/spec_store_bypass` and on anomaly
detection of heavy cache-probing loops typical of any cache covert channel.

## Mitigation

- Set `IA32_SPEC_CTRL.SSBD` (bit 2) to disable store-bypass speculation, at the
  cost of performance — hence the `prctl`/`seccomp` opt-in model.
- Process isolation and removing high-resolution timers / shared arrays in
  sandboxes (browser JITs) breaks the exfiltration channel.

## References

- [Speculative Store Bypass — Wikipedia](https://en.wikipedia.org/wiki/Speculative_Store_Bypass)
- [Red Hat: CVE-2018-3639 (SSBD)](https://access.redhat.com/security/vulnerabilities/ssbd)
- [Cyberus Technology: Spectre V4 Store-Load Vulnerability](https://www.cyberus-technology.de/posts/intel-store-load-spectre-vulnerability/)
