# Foreshadow-NG (L1 Terminal Fault)

> Generalize Foreshadow's L1TF leak beyond SGX to OS/SMM and across VM boundaries: a non-present page-fault transiently forwards L1D cache contents addressed by raw PTE physical bits, leaking *any* data resident in L1.

## Mechanism

!!! note "Why it works"
    When a page-table entry has its **present bit clear**, x86 still continues
    speculatively: the CPU forwards the **physical address bits stored in the
    PTE** to the **L1 data cache** before the *terminal* page fault is resolved.
    If a line at that physical address is in L1, its contents are **transiently
    returned** to dependent instructions — *L1 Terminal Fault (L1TF)*.

    Foreshadow (CVE-2018-3615) used this against **SGX** enclaves. **Foreshadow-NG**
    generalizes it:

    - **OS/SMM (CVE-2018-3620):** an attacker crafts a non-present PTE whose
      physical-address bits point at a victim physical page; the transient L1
      read leaks that page.
    - **VMM/hypervisor (CVE-2018-3646):** because the forwarded address is a
      **host physical address**, a malicious guest can read **any data in L1**,
      including other VMs and the hypervisor — defeating EPT-based isolation.

    The leak/transmit/decode invariant:

    - **Leak:** a non-present (or specially-permissioned) load transiently reads
      an L1D line addressed by attacker-controlled PTE physical bits.
    - **Transmit:** the transient value indexes a probe array, encoding it into
      cache state.
    - **Decode:** [Flush+Reload](flush-reload.md) recovers the byte.

## Walkthrough

The attacker sets up a PTE with the present bit cleared but physical bits
pointing at the target, then transiently reads it:

```c
// Conceptual L1TF leak (transient; needs a non-present PTE under attacker control).
flush(probe);
TRANSIENT {                                  // fault is suppressed/handled
    uint8_t v = *(volatile uint8_t *)mapping; // PTE present=0; phys bits -> L1D
    (void)probe[v * 4096];                    // encode transient L1 byte
}
uint8_t leaked = reload_index(probe);        // Flush+Reload recovers v
```

For the VMM variant the "physical bits" are a host physical address, so a guest
iterates host physical pages that are resident in L1 to read across the EPT
boundary.

??? example "Expected outcome (conceptual)"
    ```text
    target byte in L1 : recovered via fastest probe line
    target NOT in L1  : no transient forward -> no signal (must prime L1 first)
    ```

!!! warning
    L1TF only leaks data **resident in L1D**. Practical attacks first cause the
    victim/host to bring the target into L1 (e.g. via the victim's own accesses
    or scheduling on the sibling SMT thread).

## Mitigation

- **Flush L1D on VM entry** (microcode `L1D_FLUSH` MSR) and on enclave/SMM exit.
- **PTE inversion:** for non-present PTEs, the OS inverts the physical-address
  bits so they point at non-present/unbacked memory.
- **Core scheduling / disable SMT** so an attacker cannot share L1 with a victim.

## References

- [Foreshadow / Foreshadow-NG official site](https://foreshadowattack.eu/)
- [Intel L1TF analysis (INTEL-SA-00161 / deep dive)](https://www.intel.com/content/www/us/en/architecture-and-technology/l1tf.html)
