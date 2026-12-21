# Inception / SRSO (CVE-2023-20569)

> Speculative Return Stack Overflow: by combining phantom speculation with *Training in Transient Execution*, an unprivileged attacker overflows AMD Zen's return predictor and hijacks the speculative target of a victim `ret`, leaking arbitrary kernel memory despite all prior Spectre-v2 defenses.

## Mechanism

!!! note "Why it works (bug class / invariant)"
    Inception (Trujillo, Wikner, Razavi; ETH Zurich) is cataloged under
    **CVE-2023-20569 / AMD-SB-7005** and named **Speculative Return Stack
    Overflow (SRSO)**. It crosses the user→kernel boundary by corrupting the
    CPU's **return address predictor**, not the indirect-branch predictor that
    eIBRS/AutoIBRS and retpoline are built to protect.

    Two primitives combine:

    - **Phantom speculation:** AMD Zen's predictor can open a transient window at
      an instruction that is *not* architecturally a branch — a benign
      instruction is speculatively treated as a `call`.
    - **Training in Transient Execution (TTE):** rather than merely *leaking*
      during a transient window, the attack uses that window to **insert new
      predictions** into the branch predictors. Those inserted predictions then
      open *further* transient windows — recursion in the microarchitecture
      instead of in the architectural program.

    Chaining them, the CPU is fooled into treating an instruction as a
    *recursive call*. Each phantom "call" pushes an attacker-chosen target onto
    the return stack, and the recursion **overflows the return predictor** with
    attacker-controlled targets. A later, legitimate `ret` in the kernel then
    mispredicts to the attacker's target and speculatively runs a **disclosure
    gadget** that encodes a secret byte into the cache for
    [Flush+Reload](flush-reload.md) recovery.

    Invariant: the return predictor's contents become a function of
    attacker-controlled non-architectural state, so the direction the kernel
    speculatively "returns" to is attacker-chosen — across the whole Zen family.
    This is the AMD sibling of [Retbleed](retbleed.md) and the AMD
    [inception](inception.md) entry covers the same family; SRSO is the
    [RSB-poisoning](rsb-poisoning.md) idea pushed to a full predictor overflow.

## Walkthrough

Conceptual chain from the public ETH writeup and the kernel/AMD advisories;
gadget offsets are target-specific and intentionally omitted.

```text
1. Phantom-train: associate an attacker PC with a speculative "call" to target T.
2. Overflow (TTE): drive the phantom recursive call so the return predictor
                   fills with target T (the "return stack overflow").
3. Trigger:        enter the kernel (syscall) so a kernel RET mispredicts to T.
4. Disclosure:     T loads a secret kernel byte and touches probe[secret*STRIDE].
5. Recover:        Flush+Reload the probe array; the fast line == secret byte.
```

On a running Linux host the kernel exposes its own assessment:

```bash
# SRSO/Inception status and active mitigation
cat /sys/devices/system/cpu/vulnerabilities/spec_rstack_overflow
# e.g. "Mitigation: Safe RET" / "Vulnerable: No microcode" / "Not affected"

# Affected AMD families: 0x17 (Zen1/2), 0x19 (Zen3/4)
grep -m1 -E "vendor_id|cpu family|model name" /proc/cpuinfo
```

??? example "Reported facts (comsec.ethz.ch / kernel.org / AMD-SB-7005)"
    ```text
    Leak target:  arbitrary kernel memory, unprivileged attacker
    Leak rate:    ~39 bytes/second
    Affected:     all AMD Zen 1-4 (families 0x17, 0x19), including Zen 4
    Severity:     CVE-2023-20569, medium
    Mitigation overhead (BP flush on context switch): Zen1/1+ ~93%, Zen2 ~217%
    ```

!!! warning
    SRSO works "in the presence of all previously deployed software- and
    hardware mitigations" for Spectre-v2. eIBRS/AutoIBRS and retpoline do not
    stop it because the leak comes through the *return* predictor via phantom
    speculation, not classic indirect-branch injection.

## Detection

- `/sys/devices/system/cpu/vulnerabilities/spec_rstack_overflow` reports whether
  the running kernel considers the CPU affected and which mitigation is active.
- `perf` analysis comparing retired vs. mispredicted `ret` in kernel mode can
  indicate whether the Safe-RET path is engaged; branch-misprediction counters
  are noisy and not a reliable real-time detector on their own.
- Posture monitoring: confirm microcode revision and kernel mitigation string
  match vendor guidance for the CPU family.

## Mitigation

- **Microcode + kernel "Safe-RET"** is the Linux default: AMD microcode plus a
  software sequence that prevents the poisoned return prediction from being used.
  Modes are selectable on the kernel command line:

  ```text
  spec_rstack_overflow={off | microcode | safe-ret | ibpb | ibpb-vmexit}
  ```

- **IBPB** variants flush predictors on privilege transitions; `ibpb-vmexit`
  narrows protection to the guest→host boundary (Xen: `spec-ctrl=ibpb-entry`).
- Newer cores reporting `BpSpecReduce` show `Mitigation: Reduced Speculation`.
  AMD recommends the microcode patch or a BIOS update incorporating it for
  Zen 3 / Zen 4; the latest microcode must be loaded for mitigations to work.

## References

- [Inception: how a simple XOR can cause a Microarchitectural Stack Overflow (ETH Zurich COMSEC)](https://comsec.ethz.ch/research/microarch/inception/)
- [Speculative Return Stack Overflow (SRSO) — Linux Kernel documentation](https://docs.kernel.org/admin-guide/hw-vuln/srso.html)
- [Return Address Security Bulletin (AMD-SB-7005)](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-7005.html)
- [Xen Security Advisory 434 (CVE-2023-20569)](https://seclists.org/oss-sec/2023/q3/97)
