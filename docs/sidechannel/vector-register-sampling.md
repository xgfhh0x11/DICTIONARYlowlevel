# Vector Register Sampling

> A Microarchitectural Data Sampling (MDS) variant in which stale data from SSE/AVX/AVX-512 vector registers can be transiently inferred across process and SMT-sibling boundaries.

## Mechanism

!!! note "The invariant"
    Vector Register Sampling (VRS), tracked as **CVE-2020-0548** under **INTEL-SA-00329** (CVSS base 2.8, "Low"), is a member of the Microarchitectural Data Sampling (MDS) family. MDS-class bugs share one root cause: small CPU-internal staging structures (fill buffers, store buffers, load ports) are *not* partitioned per security domain, and a faulting or assisting load can transiently forward whatever stale bytes happen to sit in such a structure to the dependent micro-ops in the speculative window. For VRS, the leaked remnants are the contents of **vector registers** (the data moved through the SSE/AVX/AVX-512 datapath). Under specific conditions â€” notably vector operations executing after a period of vector inactivity â€” partial values of a *previous* vector operation, possibly belonging to another process or the other SMT thread on the same physical core, can be sampled. As with all MDS, the leaked bytes cannot be addressed directly; the attacker observes them only as a transient, then exfiltrates them through a conventional covering channel (e.g. [Flush+Reload](flush-reload.md)). VRS does not let you *choose* an address â€” it samples whatever vector data is currently in flight.

## Walkthrough

This is a conceptual, defensive walkthrough. The structure mirrors any MDS sampler and does not contain a working leak primitive.

1. **Check whether the buffer-overwrite mitigation is active.** On Linux the MDS/MDS-class status is exposed under sysfs:

   ```bash
   grep -r . /sys/devices/system/cpu/vulnerabilities/mds
   ```

2. **Confirm the CPU exposes MD_CLEAR.** The microcode mitigation repurposes the legacy `VERW` instruction to scrub microarchitectural buffers; its availability is advertised by the `md_clear` CPU flag:

   ```bash
   grep -o 'md_clear' /proc/cpuinfo | head -n1
   ```

3. **Understand the (non-functional) sampling shape.** An MDS sampler triggers a faulting/assisting load, lets the transient forward a stale byte into a dependent vector op, and reads it out of a cache covering channel. For VRS the stale source is the vector register datapath rather than a generic fill buffer.

!!! warning
    VRS is a *sampling* primitive, not an arbitrary read. It cannot target a chosen address; it observes whatever vector data was recently resident, so practical attacks require many samples plus statistics to reconstruct a secret. The published CVSS of 2.8 reflects this difficulty.

??? example "Expected behavior on a patched system"
    ```
    /sys/devices/system/cpu/vulnerabilities/mds:Mitigation: Clear CPU buffers; SMT vulnerable
    md_clear
    ```
    On an up-to-date microcode + kernel, `VERW` clears the buffers on every privilege-domain transition, so a sampler observes only the scrubbed (zeroed) value instead of stale vector data. With SMT enabled the sibling thread can still be exposed during co-resident execution, which is why the status string may still read "SMT vulnerable."

## Detection

There is no reliable software-side detection of an in-progress VRS sampler; the transient operations leave no architectural trace. Defensive posture is to confirm the `md_clear`/buffer-clear mitigation is enabled (see the sysfs and `/proc/cpuinfo` checks above) and to monitor microcode revisions against Intel's advisory list.

## Mitigation

- Apply Intel microcode that enables **MD_CLEAR**, so that a `VERW` (and, where applicable, `L1D_FLUSH`) overwrites the microarchitectural buffers on domain transitions â€” see [mds-buffer-clear](../mitigation/mds-buffer-clear.md) and [microcode-mitigations](../mitigation/microcode-mitigations.md).
- Disabling SMT removes the cross-thread same-core exposure window.
- Intel's initial 2020 mitigation for this class was found incomplete and was followed by a corrected microcode revision; keep microcode current.

## References

- [Intel â€” Vector Register Sampling (CVE-2020-0548), INTEL-SA-00329](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/vector-register-sampling.html)
- [Red Hat Bugzilla 1788786 â€” CVE-2020-0548 Vector Register Data Sampling](https://bugzilla.redhat.com/show_bug.cgi?id=1788786)
- [VMware response to Vector Register Sampling (CVE-2020-0548)](https://knowledge.broadcom.com/external/article/336878/vmware-response-to-vector-register-sampl.html)
