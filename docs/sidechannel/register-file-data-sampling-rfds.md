# Register File Data Sampling / RFDS (CVE-2023-28746)

> A domain-bypass transient-execution attack on Intel Atom (E-)cores that lets an attacker infer stale values left behind in the integer, floating-point, and vector register files.

## Mechanism

!!! note "Why the boundary breaks"
    RFDS is an [MDS](microarchitectural-data-sampling.md)-style **sampling** leak,
    but the leaking structure is the **register file** rather than a load/store/
    fill buffer. On affected Intel Atom (efficiency) cores, certain transient
    (mis-speculated) operations can read **stale data still resident in register
    file entries** that belonged to a previous context — another process, the
    kernel, or a previous task on the same core.

    The invariant that breaks is **register-file scrubbing on a context/domain
    transition**. The CPU does not guarantee that a register-file entry is cleared
    before a different security domain can transiently observe it, so:

    - **Leak:** a faulting/assisting/transient instruction reads a register-file
      slot and obtains a stale value (FP/vector on all affected cores; *also
      integer* on Gracemont).
    - **Transmit:** the stale value is used in a dependent transient access that
      encodes it into cache state.
    - **Decode:** a cache-timing oracle such as [Flush+Reload](flush-reload.md)
      recovers the byte. Because it is sampling, the attacker cannot address a
      specific secret — only observe whatever recently transited the register file
      — so the attack is repeated and averaged.

    Affected cores include Goldmont, Goldmont Plus, Tremont, and Gracemont — the
    E-cores in Alder Lake and Raptor Lake. Notably **none of these cores support
    SMT**, so there is no cross-thread variant; leakage is across sequential
    context switches on the same logical core.

## Walkthrough

From Intel's advisory and the Linux kernel documentation, the conceptual flow
mirrors MDS:

```c
// Conceptual RFDS sampling loop (transient; requires affected Atom core).
flush(probe);                       // clear covert-channel buffer
transient_window {                  // fault/assist that mis-speculates
    v = read_some_register();       // transiently reads a STALE register-file slot
    (void) probe[v * 4096];         // encode stale byte into cache state
}
// time probe[] -> fastest line index == sampled stale byte
```

High-level reproduction:

1. Induce a transient window where a register read can forward stale data.
2. Encode the sampled byte through a cache-indexed probe array.
3. Recover it with Flush+Reload and repeat to reassemble a victim secret that
   recently passed through a register (e.g. crypto state copied across a syscall
   or context switch).

??? example "Sampled output (conceptual)"
    ```text
    sampled 0x2f hits=611
    sampled 0x00 hits=20
    => stale register bytes reassembled by repetition + alignment
    ```

!!! warning
    The threat model is **cross-domain on the same core**: user-to-kernel,
    guest-to-host (VM entry/exit), and task-to-task transitions are where stale
    register data crosses a boundary.

## Detection

- RFDS itself is silent at the architectural level; on Linux check the
  enumeration via the sysfs file
  `/sys/devices/system/cpu/vulnerabilities/reg_file_data_sampling`, which reports
  `Not affected`, `Vulnerable`, `Vulnerable: No microcode`, or
  `Mitigation: Clear Register File`.
- Confirm `RFDS_NO` (IA32_ARCH_CAPABILITIES bit 27) vs `RFDS_CLEAR` (bit 28) to
  know whether a host needs clearing microcode.
- Behaviorally, watch for processes generating high rates of faulting/assisting
  instructions paired with cache-probing patterns (the generic MDS/Flush+Reload
  detection heuristic), e.g. spikes in machine-clears or page-fault rates.

## Mitigation

- Apply the **microcode update** for INTEL-SA-00898; affected parts then enumerate
  `RFDS_CLEAR`, which makes the `VERW` instruction also overwrite the affected
  register-file entries.
- The OS reuses the existing MDS/`VERW` clearing sequence on
  **return-to-user** and **before VM entry** to scrub stale register data; recent
  Linux kernels gate this on the `reg_file_data_sampling` mitigation.
- Where the workload allows, the same scheduling hardening used for MDS (avoid
  co-scheduling untrusted code; flush on domain transition) applies; SMT is not a
  factor here because affected Atom cores lack it.

## References

- [Intel — Register File Data Sampling (INTEL-SA-00898)](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/register-file-data-sampling.html)
- [Linux kernel docs — Register File Data Sampling (RFDS)](https://docs.kernel.org/admin-guide/hw-vuln/reg-file-data-sampling.html)
- [Microsoft MSRC — CVE-2023-28746 (RFDS)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-28746)
