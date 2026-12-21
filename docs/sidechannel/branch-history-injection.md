# Branch History Injection

> Spectre-BHB / BHI: poison the global branch history from user mode so that, after entering the kernel, an indirect branch mispredicts to an attacker-chosen disclosure gadget — defeating eIBRS/CSV2 hardware Spectre-v2 mitigations.

## Mechanism

!!! note
    Hardware Spectre-v2 mitigations (Intel **eIBRS**, Arm **CSV2**) stop an
    attacker in one privilege domain from *injecting branch targets* that a
    higher domain will use. But these mitigations do **not** isolate the
    **Branch History Buffer (BHB)** — the global record of recently-taken
    branch directions/targets that indexes the indirect branch predictor. The
    invariant BHI exploits: the BHB is shared across the user→kernel boundary,
    so an unprivileged process can execute a tailored sequence of branches to
    drive the BHB into a chosen state **before** issuing a syscall. After the
    transition into the kernel, a kernel **indirect branch** consults the
    predictor with the attacker-shaped history and selects a predictor entry
    whose target is a kernel **disclosure gadget**. That gadget transiently
    executes, accesses secret kernel memory, and leaves a cache footprint the
    attacker reads back. Because the *targets* are legitimate kernel targets and
    only the *history* is poisoned, eIBRS/CSV2 do not prevent it.

## Walkthrough

1. **Shape the BHB.** From user mode, run a crafted branch sequence so the
   global history matches the kernel context where the target indirect branch
   lives:

```c
// Execute a precise sequence of taken/not-taken branches to push the BHB
// into the state that, in-kernel, will steer the victim indirect branch.
void shape_bhb(const branch_step_t *seq, int n) {
    for (int i = 0; i < n; i++)
        if (seq[i].taken) asm volatile("jmp 1f\n1:");   // history-shaping jumps
}
```

2. **Enter the kernel.** Issue a syscall whose path contains an indirect branch
   reachable with the shaped history; it mispredicts into a disclosure gadget.

3. **Leak + decode.** The gadget transiently reads kernel data and touches a
   user-visible probe array; FLUSH+RELOAD recovers the byte:

```c
flush(probe);                 // evict probe array
syscall_that_misspeculates(); // transient kernel gadget runs
reload_and_time(probe);       // cache hit reveals the leaked byte
```

??? example "Expected results (VUSec)"
    ```
    Variant:   Spectre-BHB / BHI
    CVEs:      CVE-2022-0001 (intra-mode BTI), CVE-2022-23960 (Arm),
               CVE-2022-0002 related class
    Bypasses:  eIBRS (Intel), CSV2 (Arm) hardware Spectre-v2 mitigations
    Affected:  Intel since Haswell (incl. Ice Lake-SP, Alder Lake); some Arm
    Demo:      end-to-end userland->kernel leak ~160 B/s on eIBRS systems
    ```

## Detection

Performance counters on branch mispredictions are noisy; practical detection is
weak. Defenses are preventive rather than detective.

## Mitigation

**BHB-clearing sequence** on kernel entry (software `clear_bhb` loop), Intel's
recommended eIBRS+ mitigations, **retpoline** for indirect branches, disabling
unprivileged eBPF (which supplies easy gadgets), and call-depth tracking. Linux
shipped a BHB-clearing routine and `spectre_bhi` controls.

## References

- [Branch History Injection (VUSec project page)](https://www.vusec.net/projects/bhi-spectre-bhb/)
- [Intel: Branch History Injection and Intra-mode Branch Target Injection](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/branch-history-injection.html)
