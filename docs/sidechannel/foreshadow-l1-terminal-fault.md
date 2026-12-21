# Foreshadow / L1 Terminal Fault (CVE-2018-3615)

> A transient-execution attack that abuses an Intel page-fault (terminal fault) condition to read data resident in the L1 data cache from inside an SGX enclave, breaking enclave confidentiality.

## Mechanism

!!! note "Bug class: transient read on a terminal page fault before permission resolution"
    A **terminal fault** occurs when a page-table entry has its present bit
    clear (or otherwise cannot complete translation) — the access is destined to
    fault. On affected Intel cores, while the fault is still being resolved the
    core may **speculatively forward data from the L1 data cache using the raw
    physical address taken from the otherwise-invalid PTE**, before the
    permission/abort logic squashes the operation. For SGX (CVE-2018-3615),
    enclave memory is encrypted in DRAM but appears in plaintext in L1 while in
    use; an access to enclave pages from outside raises an abort/fault, yet the
    transient path can still leak the L1-resident plaintext into a covert
    channel. The invariant broken is that **SGX's access-control check is
    supposed to gate the value, not merely the architectural result**: the
    transient execution observes enclave data before the check completes, then
    encodes it via a Flush+Reload-style cache channel. Because the leak is keyed
    on a physical address present in L1, the attacker needs the secret to be
    cached; tooling can prime that condition. The OS/SMM and VMM/EPT variants
    (CVE-2018-3620 / CVE-2018-3646, "Foreshadow-NG") generalize the same
    terminal-fault primitive beyond enclaves to kernel, hypervisor, and
    cross-VM memory.

## Walkthrough

foreshadowattack.eu and the USENIX Security 2018 paper describe the SGX attack
conceptually.

??? example "High-level reproduction (from the public paper)"
    1. **Target enclave data in L1.** Arrange for the secret enclave bytes to be
       resident in the L1 data cache (the enclave touching them, or attacker
       priming).
    2. **Create a terminal fault.** Access the enclave/secret page through a
       mapping whose PTE will fault (e.g. not-present), so the access is
       destined to abort but still triggers transient forwarding from L1.
    3. **Transiently encode the byte.** During the window, a dependent load
       indexes a probe array: `tmp = probe[secret_byte * 4096]`.
    4. **Recover via cache timing.** After the fault is delivered, time the probe
       array; the cached line reveals the leaked byte (Flush+Reload).
    5. **Iterate.** Repeat byte-by-byte to dump enclave secrets, including SGX
       sealing/attestation keys, undermining remote attestation trust.

## Detection

!!! warning "Faint runtime signals; rely on mitigation state"
    - **Exception/PMU anomalies** — abnormally high rates of handled page faults
      or `machine_clears` from one thread can suggest L1TF-style probing, but
      are noisy.
    - **Mitigation reporting** — check
      `/sys/devices/system/cpu/vulnerabilities/l1tf` for "Mitigation" status and
      confirm microcode exposing `L1D_FLUSH` (MSR) is loaded.
    - **Configuration drift** — alert on SMT being re-enabled on hypervisors that
      require it off, or `l1tf=off` / `kvm-intel.vmentry_l1d_flush=never` boots.
    - For SGX, treat **unexpected enclave debug interfaces / single-stepping
      tooling** on the host as suspicious.

## Mitigation

!!! note "Microcode + L1D flush, PTE inversion, and SMT discipline"
    - **L1D cache flush on transitions:** microcode adds an `L1D_FLUSH` control;
      the hypervisor flushes L1D on VM entry to deny guests visibility into
      stale host/other-guest data (the VMM variant).
    - **PTE inversion:** the OS inverts the physical-address bits of not-present
      PTEs so a terminal fault cannot reference valid cached physical memory
      (the OS/SMM variant).
    - **Disable SMT / core scheduling** where sibling-thread L1 sharing is in
      scope, since L1D flush alone does not isolate a concurrently running sibling.
    - **SGX:** apply microcode and updated SGX TCB; affected attestation keys are
      revoked/rotated via TCB recovery. Newer Intel silicon (Cascade Lake and
      later) includes hardware fixes — track per-CPU `l1tf` status.
    - See **foreshadow-ng** for the OS/VMM/SMM generalizations.

## References

- [Foreshadow attack site (foreshadowattack.eu)](https://foreshadowattack.eu/)
- [Intel — L1 Terminal Fault (INTEL-SA-00161)](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/l1-terminal-fault.html)
- [INTEL-SA-00161 advisory](https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00161.html)
- [Wikipedia — Foreshadow](https://en.wikipedia.org/wiki/Foreshadow)
