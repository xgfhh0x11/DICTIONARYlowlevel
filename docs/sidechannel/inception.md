# Inception

> Speculative Return Stack Overflow (SRSO): combine phantom speculation with in-transient training to overflow AMD Zen's return predictor, hijacking speculative `ret` targets to leak arbitrary kernel memory.

## Mechanism

!!! note "Why it works"
    Inception (Trujillo et al., ETH Zurich, CVE-2023-20569), also called
    **Speculative Return Stack Overflow (SRSO)**, fuses two primitives on AMD
    Zen cores:

    - **Phantom speculation** (see `../arch/phantom-speculation.md`): the
      branch predictor can create a transient control-flow window at an
      instruction that is *not* a branch at all. As the authors put it, "a
      seemingly harmless XOR instruction can behave like a `call`
      instruction" — the CPU speculatively treats it as a call.
    - **Training In Transient Execution (TTE):** instead of merely *leaking*
      during a transient window, the attack uses that window to **insert new
      predictions into the branch predictor**. Those freshly inserted
      predictions then trigger *future* transient windows — recursion in the
      microarchitecture rather than in the architectural program.

    Put together, the CPU is fooled into believing a XOR is a *recursive call*.
    Each phantom "call" pushes an attacker-chosen target onto the **Return
    Stack Buffer / Return Address Predictor**, and the recursion **overflows
    that stack** with attacker-controlled return targets. A later, legitimate
    `ret` in the victim (e.g. in the kernel) then mispredicts to the
    attacker's target and **speculatively executes a disclosure gadget**,
    encoding kernel data into the cache for a [Flush+Reload](flush-reload.md)
    recovery.

    The key invariant: the return predictor's contents become a function of
    attacker-controlled non-architectural state, so the *direction the kernel
    speculatively "returns" to is attacker-chosen* — across the entire AMD Zen
    family, even with prior Spectre-v2 mitigations in place.

## Walkthrough

The end-to-end attack is a transient-execution chain; exact gadget offsets are
target-specific. Conceptually the unprivileged attacker:

```text
1. Phantom-train:  make the predictor associate an attacker PC (a XOR) with a
                   "call" to an attacker-chosen target T.
2. Overflow (TTE): drive the phantom "recursive call" so the RSB/RAP fills
                   with target T (return-stack overflow).
3. Trigger:        invoke the kernel (syscall) so a kernel RET mispredicts to T.
4. Disclosure:     T is a gadget that loads secret kernel byte and touches
                   probe[secret * 4096]  -> secret encoded in cache.
5. Recover:        Flush+Reload the probe array -> fastest line == secret byte.
```

On a running system you can inspect the kernel's view of the vulnerability and
mitigation directly:

```bash
# Report the SRSO/Inception status on this CPU.
cat /sys/devices/system/cpu/vulnerabilities/spec_rstack_overflow
# e.g.: "Mitigation: Safe RET"
#       "Vulnerable: No microcode"
#       "Not affected"

# Confirm AMD family (0x17 = Zen1/2, 0x19 = Zen3/4 are affected).
grep -m1 -E "vendor_id|cpu family|model name" /proc/cpuinfo
```

??? example "Reported facts (from comsec.ethz.ch / kernel.org)"
    ```text
    Leak target:   arbitrary kernel memory, unprivileged attacker
    Leak rate:     ~39 bytes/second
    Affected:      all AMD Zen CPUs, generations 1-4 (families 0x17, 0x19),
                   including Zen 4
    Mitigation overhead (branch-predictor flush on context switch):
                   Zen 1/1+ ~93.1% , Zen 2 ~216.9%
    ```

!!! warning
    Inception works "in the presence of all previously deployed software- and
    hardware mitigations" for Spectre-v2 — eIBRS/AutoIBRS and retpoline do not
    stop it, because the leak comes through the *return* predictor via phantom
    speculation, not classic indirect-branch injection.

## Detection

- `/sys/devices/system/cpu/vulnerabilities/spec_rstack_overflow` reports
  whether the running kernel considers the CPU affected and which mitigation is
  active.
- Performance-counter analysis (`perf`) comparing retired vs. mispredicted
  `ret` instructions in kernel mode can confirm whether the Safe-RET path is
  engaged.

## Mitigation

- **Microcode + kernel "Safe-RET"** is the Linux default: AMD microcode plus a
  software sequence that prevents the poisoned return prediction from being
  used. Other modes exist (`ibpb`, `ibpb-vmexit`, `microcode`) and can be
  selected on the kernel command line:

  ```text
  spec_rstack_overflow={off | microcode | safe-ret | ibpb | ibpb-vmexit}
  ```

- **IBPB** (Indirect Branch Prediction Barrier) variants flush the predictor on
  privilege transitions; `ibpb-vmexit` narrows protection to guest->host.
- Newer cores (e.g. with the `BpSpecReduce` feature) report
  `Mitigation: Reduced Speculation` automatically. AMD recommends applying the
  microcode patch or a BIOS update incorporating it for Zen 3 / Zen 4.

## References

- [Inception: how a simple XOR can cause a Microarchitectural Stack Overflow — ETH Zurich COMSEC](https://comsec.ethz.ch/research/microarch/inception/)
- [Speculative Return Stack Overflow (SRSO) — The Linux Kernel documentation](https://docs.kernel.org/admin-guide/hw-vuln/srso.html)
- [Return Address Security Bulletin (AMD-SB-7005)](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-7005.html)
