# Meltdown-P

> Foreshadow / L1 Terminal Fault: when a page-table entry's *present* bit is clear, the CPU still speculatively forwards data from the L1 data cache addressed by the PTE's raw physical bits, transiently leaking any line resident in L1 before the terminal fault retires.

## Mechanism

!!! note "Why it works"
    On x86, address translation for a load proceeds in stages. When the CPU walks
    a page table and finds a PTE with the **present bit clear** (or with reserved
    bits set), the access *must* fault — this is a **terminal fault**. But before
    that fault is architecturally raised, affected Intel cores **speculatively
    continue** as if the page were present, taking the **physical-address bits
    encoded in the PTE itself** and probing the **L1 data cache** with them.

    If a line at that (attacker-influenced) physical address is currently in L1D,
    its bytes are **transiently forwarded** to dependent instructions. The fault
    is later delivered and architectural state rolled back — but the secret has
    already been encoded into the cache via a covert channel.

    In the taxonomy of Canella et al., this is **Meltdown-P** (P = present bit).
    Intel calls it **L1 Terminal Fault (L1TF)**. Three boundaries are affected:

    - **Meltdown-P / Foreshadow on SGX (CVE-2018-3615):** the original attack
      reads enclave memory — attestation and sealing keys — from outside the
      enclave, *without any code vulnerability in the enclave*.
    - **OS / SMM (CVE-2018-3620):** an attacker crafts a non-present PTE whose
      physical bits point at a victim physical page; the transient L1 read leaks
      that page across the user/kernel boundary.
    - **VMM / hypervisor (CVE-2018-3646):** the forwarded address is a **host
      physical address**, so a malicious guest can read any data resident in L1,
      including other VMs and the hypervisor — defeating EPT isolation. This is
      the [Foreshadow-NG](foreshadow-ng.md) generalization.

    The leak/transmit/decode invariant:

    - **Leak:** a non-present (terminal-faulting) load transiently reads an L1D
      line addressed by PTE physical bits.
    - **Transmit:** the transient value indexes a probe array, encoding it in cache.
    - **Decode:** [Flush+Reload](flush-reload.md) recovers the byte.

## Walkthrough

The attacker arranges a PTE with the present bit cleared but whose physical bits
point at the target line, then issues a transient read:

```c
// Conceptual L1TF leak. Requires a non-present PTE under attacker control
// (e.g. a swapped-out / PROT_NONE mapping the attacker can influence).
flush(probe);                                // clear the covert channel
TRANSIENT {                                  // fault is suppressed/handled
    uint8_t v = *(volatile uint8_t *)mapping; // PTE present=0; phys bits -> L1D
    (void)probe[v * 4096];                    // encode transient L1 byte
}
uint8_t leaked = reload_index(probe);        // Flush+Reload recovers v
```

For the VMM variant the forwarded "physical bits" are a **host** physical
address, so a guest sweeps host physical pages resident in L1 to read across the
EPT boundary.

??? example "Constraint: data must be in L1D"
    ```text
    target byte present in L1D : recovered via the fastest probe line
    target NOT in L1D          : no transient forward -> no signal
    ```
    L1TF only leaks data **resident in L1D**. Practical attacks first cause the
    victim/host to bring the target into L1 (e.g. via the victim's own accesses,
    or by scheduling on the sibling SMT thread that shares the same L1D).

## Detection

Read the kernel's vulnerability reporting interface:

```console
$ cat /sys/devices/system/cpu/vulnerabilities/l1tf
Mitigation: PTE Inversion; VMX: cache flushes, SMT vulnerable
```

Values range from `Not affected` to `Mitigation: PTE Inversion` with appended
`VMX` (cache-flush) and `SMT` status. From inside a victim, an L1TF attacker is
hard to spot directly; host-side, tight fault-handling + Flush+Reload timing
loops are a weak heuristic.

## Mitigation

- **PTE inversion** (unconditional, no measurable cost): for non-present PTEs the
  OS inverts the physical-address bits so they point at non-cacheable / unbacked
  memory, denying the attacker a useful physical target.
- **L1D flush on VM entry** via microcode (`L1D_FLUSH` MSR). KVM exposes
  `kvm-intel.vmentry_l1d_flush=cond` (default, flush after audited paths) or
  `=always` (flush on every VMENTER); flush also on enclave/SMM exit.
- **Disable SMT** (`nosmt`) or use core scheduling so an attacker cannot share
  L1D with a victim on a sibling hyperthread.
- Recent Intel CPUs enumerating `RDCL_NO` are not affected and need no flush.

## References

- [Foreshadow / Foreshadow-NG official site](https://foreshadowattack.eu/)
- [Intel L1TF advisory (INTEL-SA-00161)](https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00161.html)
- [Linux kernel admin-guide: L1TF](https://www.kernel.org/doc/html/latest/admin-guide/hw-vuln/l1tf.html)
- [Canella et al., A Systematic Evaluation of Transient Execution Attacks and Defenses (USENIX Security 2019)](https://www.usenix.org/conference/usenixsecurity19/presentation/canella)
