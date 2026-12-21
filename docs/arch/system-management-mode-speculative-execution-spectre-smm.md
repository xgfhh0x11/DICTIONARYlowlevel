# System Management Mode speculative execution / Spectre-SMM (CVE-2017-5715)

> A Spectre-style bounds-check-bypass gadget inside an SMI handler can transiently read SMRAM despite SMRR, leaking ring -2 secrets through a cache covert channel.

## Mechanism

!!! note "The invariant"
    SMRR makes SMRAM **architecturally** inaccessible outside SMM. But Spectre
    targets the *transient* (speculative) domain, which SMRR does not govern.
    Consider an SMI handler with a classic bounds check:
    `if (x < array1_size) y = array2[array1[x] * 512];`. When the SMI handler
    runs *inside SMM*, it has legitimate access to SMRAM. If `x` is supplied by
    the less-privileged caller and the branch mispredicts, the CPU speculatively
    loads `array1[x]` from an out-of-bounds (attacker-chosen) address — including
    SMRAM — and then uses the secret byte to index `array2`, leaving a
    secret-dependent footprint in the cache. SMRR's invariant ("no non-SMM access
    to SMRAM") holds architecturally, but the speculative read happens *while the
    handler is in SMM*, and the cache state survives the rollback. The secret is
    then recovered with FLUSH+RELOAD from ring 0. Equivalently, Spectre v2
    (`CVE-2017-5715`) can steer SMM speculation into an attacker-chosen gadget.

## Walkthrough

From Eclypsium's public demonstration (already-disclosed, mitigated):

1. Find/induce a bounds-check gadget in an SMI handler that reads an array using
   a caller-controlled index, then uses the loaded value to index a second array.
2. From ring 0, mistrain the relevant branch predictor, flush the covert-channel
   array (`array2`), and raise the SMI with an out-of-bounds index.
3. The handler speculatively reads SMRAM and touches
   `array2[secret * 512]`, caching one line.
4. Back in ring 0, FLUSH+RELOAD over `array2` reveals which line was cached →
   one secret byte of SMRAM. Repeat to dump SMRAM.

```text
# Conceptual covert-channel line (inside the speculative window):
temp &= arrays_ptr->array2[arrays_ptr->array1[x] * 512];
# ring 0 then times reloads of array2[i*512] (FLUSH+RELOAD) to read 'secret'
```

This uses the same machinery as `spectre-v1-bounds-check-bypass-kernel-gadget.md`
and exfiltrates via `flush-reload`, just with SMRAM as the secret region.

!!! warning
    Educational/defensive; reproduce conceptually from the public Eclypsium
    writeup and Intel guidance. The novel element vs. classic Spectre is only the
    *secret domain* (SMRAM behind SMRR).

## Detection

- Audit SMI handlers for Spectre-v1 bounds-check gadgets operating on
  caller-controlled indices; look for missing speculation barriers.
- Performance counters for unusual cache-miss/FLUSH+RELOAD patterns correlated
  with SMIs (noisy; mostly a research signal).

## Mitigation

- Insert `LFENCE` speculation barriers after bounds checks in SMI handlers
  (Intel's firmware Spectre-v1 guidance).
- Apply microcode/IBRS-class mitigations for the Spectre-v2 (CVE-2017-5715) path;
  restrict SMM's physical memory mappings per UEFI memory-protection guidance.

## References

- [Eclypsium — System Management Mode Speculative Execution Attacks](https://eclypsium.com/blog/system-management-mode-speculative-execution-attacks/)
- [Intel — Host Firmware Speculative Execution Side Channel Mitigation](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/host-firmware-speculative-side-channel-mitigation.html)
