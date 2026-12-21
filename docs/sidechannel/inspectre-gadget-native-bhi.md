# InSpectre Gadget / Native BHI (CVE-2024-2201)

> Native (no-eBPF) Branch History Injection: drive cross-privilege Spectre-v2 against the Linux kernel using disclosure gadgets *already present* in kernel code, defeating the "disable unprivileged eBPF" mitigation and surviving (Fine)IBT.

## Mechanism

!!! note
    Branch History Injection (see [./branch-history-injection.md](branch-history-injection.md))
    poisons the global **Branch History Buffer** from user mode so that, after a
    syscall, a kernel indirect branch mispredicts into an attacker-chosen target.
    The original 2022 PoC leaned on **unprivileged eBPF** to plant a convenient
    disclosure gadget in kernel address space, so vendors mitigated by
    **disabling unprivileged eBPF**. Native BHI removes that crutch: the invariant
    it exploits is that the kernel image *itself already contains* speculative
    disclosure gadgets reachable via history-poisoned indirect branches. Because
    the mispredicted targets are legitimate kernel code and only the *history* is
    attacker-shaped, hardware Spectre-v2 mitigations (eIBRS) do not isolate the
    BHB across the user→kernel boundary, and removing eBPF removes nothing
    structural. The companion tool **InSpectre Gadget** uses symbolic execution
    to reason about *exploitability* of candidate gadgets — modeling constraints,
    attacker-controlled values, and the leak channel — rather than just
    pattern-matching, surfacing gadgets that are actually usable.

## Walkthrough

High-level, drawn from the VUSec project page and the USENIX Security 2024 paper.

1. **Scan the kernel for usable gadgets.** InSpectre Gadget symbolically analyzes
   kernel code reachable from indirect branches, classifying fragments by
   whether an attacker can control the speculatively-loaded address and observe
   the result. On Linux 6.6-rc4 the authors report on the order of ~1,500
   exploitable gadgets plus ~2,100 dispatch gadgets.

2. **Shape branch history, then enter the kernel.** As in classic BHI, a crafted
   user-mode branch sequence pushes the BHB into the state that, in-kernel,
   steers a victim indirect branch toward a chosen disclosure gadget — no eBPF
   program required.

```text
user: shape global branch history  ->  syscall  ->  kernel indirect branch
      mispredicts into a *native* kernel disclosure gadget (transient)
```

3. **Transient leak + decode.** The native gadget transiently loads
   attacker-influenced kernel memory and leaves a microarchitectural footprint
   (cache state) that is recovered with a covering channel such as
   [./flush-reload.md](flush-reload.md).

??? example "Reported results (VUSec / USENIX Sec '24)"
    ```
    Class:     Native BHI (cross-privilege Spectre-v2 / Spectre-BHB)
    CVE:       CVE-2024-2201
    Bypasses:  "disable unprivileged eBPF" mitigation; survives (Fine)IBT
    Leak rate: ~3.5 kB/s of arbitrary kernel memory (demo)
    Affected:  Intel systems already susceptible to BHI; advisories from
               Intel, Red Hat, SUSE, Xen, Illumos, Triton
    ```

!!! warning
    The authors note **FineIBT** narrows but does not fully close the
    speculation window — under contention the window widens enough to reach many
    discovered gadgets, so CFI-style indirect-branch hardening alone is not a
    complete defense here.

## Detection

- This is a microarchitectural transient-execution attack: there is **no
  architectural artifact** in syscall traces, so signature-based EDR will not see
  the leak itself.
- Watch for **proxy behaviors**: processes performing tight syscall loops paired
  with high-resolution timing and cache-eviction patterns characteristic of a
  covert channel (see [./flush-reload.md](flush-reload.md),
  [./prime-probe.md](prime-probe.md)).
- Inventory exposure: check `/sys/devices/system/cpu/vulnerabilities/spectre_v2`
  and confirm whether the platform reports BHI-specific mitigation status; an
  "eBPF disabled" status alone is **not** sufficient against native BHI.
- Anomalous HPC signals (elevated branch mispredictions correlated with
  cache-miss bursts in an untrusted process) can be a coarse hunting heuristic.

## Mitigation

- Apply vendor kernel updates addressing **CVE-2024-2201**; track the relevant
  Intel, Red Hat, SUSE, and Xen advisories for your platform.
- Enable the **BHI hardware/software mitigation** appropriate to the CPU
  (e.g., the kernel's BHI clearing sequence / `BHI_DIS_S` where available);
  do not rely on "unprivileged eBPF disabled" as the BHI defense.
- Keep (Fine)IBT enabled as defense-in-depth, but understand it is incomplete
  against this class.
- For sensitive kernels/hypervisors, combine indirect-branch hardening with the
  CPU's branch-history clearing on privilege transitions.

## References

- [InSpectre Gadget / Native BHI — VUSec project page](https://www.vusec.net/projects/native-bhi/)
- [InSpectre Gadget: Inspecting the Residual Attack Surface of Cross-Privilege Spectre v2 (USENIX Security 2024 PDF)](https://www.usenix.org/system/files/usenixsecurity24-wiebing.pdf)
- [CVE-2024-2201 (Tenable)](https://www.tenable.com/cve/CVE-2024-2201)
- [New Spectre v2 attack impacts Linux systems on Intel CPUs (BleepingComputer)](https://www.bleepingcomputer.com/news/security/new-spectre-v2-attack-impacts-linux-systems-on-intel-cpus/)
