# Predictive Store Forwarding abuse

> AMD Zen 3+ speculatively forwards a store's data to a younger load *before* confirming the addresses actually alias — a mispredicted forward leaves secret-dependent transient state, a same-context variant of Spectre v4 / Speculative Store Bypass.

## Mechanism

!!! note "Why it works"
    Store-to-load forwarding (STLF) is a long-standing optimization: when a load
    reads an address a recent store just wrote, the CPU forwards the store's data
    straight from the store queue instead of waiting on the cache. Normally STLF
    only fires once the load and store addresses are known to match.

    **Predictive Store Forwarding (PSF)**, introduced on AMD Zen 3, goes a step
    further: it *predicts* — based on history — which store will feed a given
    load and forwards that data **speculatively, before the addresses are
    resolved.** The prediction can be wrong in two ways:

    1. the store/load pair predicted to alias actually do **not** address the
       same location, or
    2. the predicted store/load relationship is **no longer valid** (e.g. the
       store was on a path that didn't execute).

    When the prediction is wrong, younger instructions transiently execute on the
    *wrong* (forwarded) data before the core detects the misprediction and
    rolls back. Because PSF speculation is confined to the **current program
    context**, AMD characterizes its impact as similar to **Speculative Store
    Bypass (Spectre v4, CVE-2018-3639)**: a transient window where a load uses
    stale/incorrect data, whose secret-dependent effects can be exfiltrated
    through a cache covert channel. The risk is principally to code that enforces
    isolation *in software within one address space* — i.e. **sandboxes**.

## Walkthrough

PSF on its own is not a vulnerability; it requires a Spectre-v4-style gadget in a
software sandbox where a mispredicted forward lets a transient load read data the
sandbox policy forbids, then encode it into the cache.

Conceptual gadget (same shape as classic Speculative Store Bypass):

```c
// 'idx' is sandbox-controlled; the store is meant to sanitize/overwrite slot[].
slot[safe_index] = sanitized;        // store the CPU may predict will forward
char v = slot[attacker_index];       // PSF may forward the wrong store's data
char leak = probe_array[v * 4096];   // transient access -> cache footprint
// architecturally squashed, but the cache line for 'v' stays resident
```

The transient value `v` is then recovered with a cache side channel such as
[Flush+Reload](flush-reload.md) over `probe_array`.

### Disabling / controlling PSF

AMD exposes two MSR control bits in `MSR 0x48` (SPEC_CTRL):

```text
MSR 0x48, bit 2  = SSBD  (Speculative Store Bypass Disable) -> disables SSB *and* PSF
MSR 0x48, bit 7  = PSFD  (Predictive Store Forwarding Disable) -> disables ONLY PSF
```

`PSFD` is the lighter-weight knob for software that only worries about PSF and
wants to avoid the larger performance hit of full `SSBD`. Linux gained support to
toggle it:

```bash
# AMD Zen 3 PSF control (kernel command line)
nopsfd      # disable Predictive Store Forwarding
psfd        # (re)enable it
```

```bash
# Confirm SSB / PSF mitigation status on the running kernel
$ cat /sys/devices/system/cpu/vulnerabilities/spec_store_bypass
Mitigation: Speculative Store Bypass disabled via prctl
```

!!! warning
    AMD states it is "not aware of any code that would be considered vulnerable
    to PSF behavior" and rates the practical risk as **likely low** for
    general software. The realistic exposure is high-value in-process sandboxes
    (JITs, language VMs) that rely on bounds/type checks the hardware can
    transiently bypass.

## Detection

- Indirect only: like other transient-execution attacks, PSF abuse leaves
  **cache side-channel** artifacts (the leak step), so the detectable behavior is
  the surrounding Flush+Reload / Prime+Probe loop, not the PSF event itself.

## Mitigation

- Set **PSFD** (`MSR 0x48` bit 7) to disable PSF, or **SSBD** (bit 2) to disable
  both PSF and Speculative Store Bypass; expose per-process control via `prctl`
  (`PR_SPEC_STORE_BYPASS`) and the `nopsfd`/`psfd` kernel options.
- Sandboxes should not rely on data written by a store to be visible to a later
  load within a speculation window; apply Spectre-v4 hardening (serializing
  fences / process isolation) at trust boundaries.

## References

- AMD. *Security Analysis of AMD Predictive Store Forwarding.* — <https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/white-papers/security-analysis-of-amd-predictive-store-forwarding.pdf>
- LWN. *Introduce support for PSF mitigation.* — <https://lwn.net/Articles/851781/>
- Ramakrishna Saripalli. *[PATCH] Introduce support for PSF control (LKML).* — <https://lore.kernel.org/lkml/20210517220059.6452-1-rsaripal@amd.com/>
