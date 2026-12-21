# Post-Barrier Spectre (IBPB bypass)

> Mistraining the return predictor *before* an Indirect Branch Prediction Barrier (IBPB) so that poisoned predictions survive the barrier and hijack speculation afterward.

## Mechanism

!!! note
    IBPB (Indirect Branch Prediction Barrier) is meant to be a hard reset of branch
    prediction state across security boundaries: after writing it, predictions
    trained by the previous context should no longer influence the new one. Post-
    Barrier Spectre observes that on affected CPUs the barrier is **incomplete**:
    certain predictor state — notably the return predictor / Return Stack Buffer
    entries — is *retained* across IBPB. An attacker who mistrains the return
    predictor just before the barrier leaves a poisoned entry that the victim's
    returns consume after IBPB, redirecting speculation to an attacker-chosen
    gadget despite the supposed reset.

Disclosed by Wikner et al. (ETH Zurich, "Breaking the Barrier: Post-Barrier
Spectre Attacks", IEEE S&P 2025). On Intel (CVE-2023-38575) an
implementation issue let return predictions persist; on AMD Zen 1(+)/2
(tracked as the IBPB/RSB interaction, AMD-SB-1040) a "PB-Inception" variant
hijacks speculative return targets after IBPB to leak arbitrary kernel memory to
an unprivileged attacker. It defeats a defense specifically deployed to stop
cross-domain Spectre v2.

## Walkthrough

The attack timeline pivots on doing the mistraining *before* the barrier:

```text
t0  Attacker context: mistrain the return predictor toward gadget G
                      (e.g. via crafted call/return sequences).
t1  Privilege transition issues IBPB  -> expected to wipe predictor state.
t2  Victim context executes a RET; the retained poisoned entry fires,
                      speculatively redirecting to G.
t3  G performs a secret-dependent load; leak via Flush+Reload cache channel.
```

Checking the mitigation surface on Linux:

```bash
# RSB / IBPB related mitigation reporting
cat /sys/devices/system/cpu/vulnerabilities/spectre_v2
# look for "IBPB: conditional/always" and RSB filling state

# Kernel documents the RSB-related interactions here:
#   https://docs.kernel.org/admin-guide/hw-vuln/rsb.html
```

The core insight to verify on a target is whether IBPB on that microarchitecture
clears the *return* predictor; where it does not, pre-barrier return mistraining
remains exploitable until microcode + RSB-filling software fixes are applied.

## Detection

Transient, no architectural signature. Defenders track microcode versions and the
`spectre_v2` / RSB mitigation status, plus generic cache-channel anomaly detection.

## Mitigation

- Apply Intel microcode for CVE-2023-38575 and AMD guidance (AMD-SB-1040); these,
  combined with RSB filling/stuffing on context switch, ensure return predictions
  do not survive the barrier.
- On unpatched AMD Zen 1(+)/2, software RSB filling after IBPB closes the
  PB-Inception path.

## References

- [Breaking the Barrier: Post-Barrier Spectre Attacks (ETH Zurich, IEEE S&P 2025, PDF)](https://comsec-files.ethz.ch/papers/ibpb_sp25.pdf)
- [Intel: Post-barrier Return Stack Buffer Predictions (CVE-2022-26373 / related guidance)](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/post-barrier-return-stack-buffer-predictions.html)
- [AMD-SB-1040: IBPB and Return Stack Buffer Interactions](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-1040.html)
- [Linux kernel RSB-related mitigations](https://docs.kernel.org/admin-guide/hw-vuln/rsb.html)
