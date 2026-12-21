# PigeonHole / page-fault sequence attack

> A controlled-channel attack in which an untrusted operating system unmaps a protected program's pages and reads the resulting page-fault address sequence to reconstruct control flow and data.

## Mechanism

In shielded-execution threat models (Intel SGX, Haven, InkTag) the application is protected *from* the OS, yet the OS still owns the page tables. Even though it cannot read enclave memory, the OS controls which pages are present and it handles every page fault — so it learns *which page* the protected program touches each time it faults.

!!! note "Why it works"
    Page faults are a deterministic, attacker-triggerable side channel. The OS clears the present bit on the protected program's code and data pages; the next access to an unmapped page traps into the OS, which records the 4 KiB-aligned faulting address before re-mapping it and unmapping the previous one. Single-stepping the victim this way yields the exact **page-granularity access sequence** with no timing noise. Because real programs branch and access data in input-dependent ways, that page sequence is a fingerprint of the secret control/data flow — a "pigeonhole" mapping from observed page transitions back to the program's hidden state.

## Walkthrough

Xu, Cui, and Peinado (IEEE S&P 2015) introduced this as the *controlled-channel attack*. The core loop:

```text
1. Unmap:    clear the present bit on the enclave's code/data pages
             so the next access to them page-faults.

2. Observe:  on each #PF, the OS handler records the faulting page address
             (CR2 & ~0xFFF) -- one page, exactly, per fault.

3. Advance:  re-map the just-faulted page and unmap the previously
             accessed page, forcing the victim to fault again on its
             next page transition.

4. Reconstruct: the recorded page sequence is matched against the known
             page-level control/data flow of the target library.
```

```c
// Conceptual OS-side fault handler (untrusted kernel)
void page_fault_handler(uintptr_t cr2) {
    uintptr_t page = cr2 & ~0xFFFUL;
    log_page(page);                 // observed access trace
    map_present(page);              // let the victim make progress
    unmap_present(prev_page);       // re-arm the channel
    prev_page = page;
}
```

The paper demonstrated **end-to-end secret recovery** against three widely deployed libraries:

- **FreeType** (font rendering) and **Hunspell** (spell checker) — recovered complete text documents.
- **libjpeg** (JPEG decoding) — recovered the outline/structure of processed images.

The attacks were shown against Haven and InkTag, with SGX as the motivating deployment model.

!!! warning
    This channel is *deterministic and noise-free*. Unlike cache- or timing-based side channels, there is nothing to average out: the attacker sees one exact page per fault, so the leak is reliable in a single run.

## Detection

The visible symptom is an abnormally high page-fault / asynchronous-enclave-exit (AEX) rate inside the protected program. Defenses such as **T-SGX**, **Déjà Vu**, and **SGX-Shield** detect or bound excessive faults/AEXs to expose the attacker.

## Mitigation

Because paging is delegated to the untrusted OS, there is no microcode fix. Defenses make execution page-fault-oblivious: data-oblivious / control-flow-flattened code so the page sequence is input-independent; self-paging or fault-rate monitoring inside the enclave; and ORAM-style access-pattern obfuscation.

## References

- [Controlled-Channel Attacks: Deterministic Side Channels for Untrusted Operating Systems (Xu, Cui, Peinado — IEEE S&P 2015, Microsoft Research)](https://www.microsoft.com/en-us/research/publication/controlled-channel-attacks-deterministic-side-channels-for-untrusted-operating-systems/)
