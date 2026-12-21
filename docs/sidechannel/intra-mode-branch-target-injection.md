# Intra-mode Branch Target Injection

> The same-mode (e.g. user->user or kernel->kernel) variant of Spectre-v2: an indirect branch mispredicts to an aliased predictor entry trained by another indirect branch in the *same* privilege domain.

## Mechanism

!!! note "Why it works"
    Classic Spectre-v2 / Branch Target Injection (BTI) trains the indirect
    branch predictor from a *lower* privilege domain to steer a *higher*
    privilege branch (cross-mode, e.g. user training a kernel branch). Hardware
    defenses such as **eIBRS** (enhanced IBRS) and Arm **CSV2** were designed
    to stop exactly that: they isolate the *branch target state* across
    privilege modes, so an attacker can no longer inject predictor entries that
    a higher-privilege branch will consume.

    **Intra-mode BTI (IMBTI, CVE-2022-0002)** is the residual case those
    defenses do *not* cover. As Intel phrases it, IMBTI covers "exploits in
    which the specific branches used for mistraining and misprediction are
    located in the **same privilege domain**, regardless of the Branch
    History." Two indirect branches *within the same mode* can alias to the
    same indirect-predictor entry; training one steers the other. Because both
    branches live in the same privilege domain, eIBRS/CSV2 mode isolation never
    applies — there is no privilege boundary to enforce.

    It is the sibling of **Branch History Injection (BHI / Spectre-BHB,
    CVE-2022-0001)**: BHI is *cross-mode* and works by poisoning the **global
    branch history** that the predictor mixes in to pick a target entry (the
    history is shared even when target state is isolated). IMBTI instead is the
    *same-mode* member of the family. Both show that target-state isolation
    alone leaves an exploitable surface; both belong to the Spectre-BHB /
    Spectre-v2 family and are recovered through a cache covert channel such as
    [Flush+Reload](flush-reload.md).

## Walkthrough

Conceptually, an attacker controls an indirect branch in the same domain as a
victim indirect branch and arranges predictor aliasing so the victim
speculatively jumps to a chosen gadget:

```text
Same privilege domain (e.g. kernel-to-kernel via an in-kernel interpreter):

1. Locate two indirect branches B_train (attacker-influenced) and
   B_victim (security-relevant) that alias to the same predictor entry.
2. Repeatedly execute B_train so it predicts attacker target T (a gadget).
3. Cause B_victim to execute; it speculatively goes to T.
4. T reads a secret and touches probe[secret * 4096].
5. Flush+Reload the probe array -> fastest line == secret byte.
```

A historically important enabler for the *same-mode* case is the in-kernel
**unprivileged eBPF** JIT, which lets an unprivileged user place
attacker-shaped indirect branches *inside* the kernel address space. You can
check and disable it:

```bash
# Is unprivileged eBPF allowed? (0 = allowed, 1/2 = restricted)
cat /proc/sys/kernel/unprivileged_bpf_disabled

# Disable unprivileged eBPF to shrink the same-mode attack surface:
sudo sysctl kernel.unprivileged_bpf_disabled=1

# Inspect the kernel's Spectre-v2 mitigation view:
cat /sys/devices/system/cpu/vulnerabilities/spectre_v2
```

??? example "Reported facts (Intel)"
    ```text
    CVE-2022-0002  Intra-mode BTI (IMBTI)     CVSS base 4.7 (Medium)
    CVE-2022-0001  Branch History Injection   (cross-mode sibling)
    Affected:      Intel cores from Haswell onward (excl. Atom family);
                   Arm Cortex-A/Neoverse cores in the BHB family
    Isolation gap: eIBRS/CSV2 isolate branch *target* state across modes,
                   but not within a mode (IMBTI) or the branch *history* (BHI)
    ```

!!! warning
    IMBTI does not depend on injecting branch history across a privilege
    boundary — same-mode predictor aliasing is sufficient. So mitigations that
    only clear history at mode transitions (the BHI fix) do not by themselves
    address the intra-mode case.

## Detection

- `/sys/devices/system/cpu/vulnerabilities/spectre_v2` reports the active
  Spectre-v2 mitigation strategy (eIBRS, retpoline, BHB-clearing, etc.).
- The presence of `BHI_NO` enumeration (CPUs not affected) vs. software
  BHB-clearing indicates how the broader family is being handled on a host.

## Mitigation

- **Reduce the same-mode gadget surface:** disable unprivileged eBPF
  (`kernel.unprivileged_bpf_disabled=1`) so attackers cannot inject indirect
  branches into the kernel address space.
- **Retpoline** converts indirect branches into a return-based construct that
  is not steered by the indirect predictor, mitigating BTI-style attacks.
- **BHB-clearing software sequence** at privilege transitions (the primary
  fix for the BHI sibling) plus eIBRS; on CPUs enumerating `BHI_DIS_S` /
  `BHI_NO`, hardware controls are used instead.
- Apply the relevant OS/kernel updates and microcode; Intel rates the family
  "medium" severity and ships guidance for combining these controls.

## References

- [Branch History Injection and Intra-mode Branch Target Injection — Intel software security guidance](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/branch-history-injection.html)
- [Branch History Injection (BHI / Spectre-BHB) — VUSec](https://www.vusec.net/projects/bhi-spectre-bhb/)
- [Branch History Injection paper (USENIX Security 2022, Barberis et al.)](https://www.usenix.org/conference/usenixsecurity22/presentation/barberis)
