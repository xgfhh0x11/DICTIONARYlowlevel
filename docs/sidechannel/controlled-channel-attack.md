# Controlled-Channel Attack

> A deterministic, noise-free page-fault side channel by which a malicious OS recovers enclave secrets from the page-level sequence of memory accesses.

## Mechanism

Under SGX/Haven/InkTag-style threat models the OS is untrusted but still manages page tables. The attacker-controlled OS deliberately revokes access to enclave pages (clears the present bit / unmaps them), so every enclave access to those pages triggers a page fault that the OS handles — and the OS sees the faulting page address.

!!! note
    Unlike timing or cache channels, this channel is **deterministic and noise-free**: the page-granularity (4 KiB) access trace is observed exactly, one page at a time, by single-stepping the victim through page faults. The leak invariant is simply that handling a fault discloses the page the protected program just touched.

## Walkthrough

1. **Unmap.** Mark the enclave's code/data pages not-present so the next access faults.
2. **Observe.** On each page fault, record the faulting page address.
3. **Advance.** Re-map that page and unmap the previously accessed one, forcing the program to fault again on its next page transition.
4. **Reconstruct.** The result is the full page-granularity access sequence; map it against known program control/data flow.

Xu, Cui, and Peinado (IEEE S&P 2015) extracted complete text documents and the outlines of JPEG images from widely used libraries (FreeType, Hunspell, libjpeg), demonstrated on Haven and InkTag.

## Detection

Abnormally high page-fault rates inside the protected program; defenses (T-SGX, Déjà Vu, SGX-Shield) detect or limit excessive faults/AEXs.

## Mitigation

Page-fault-oblivious / data-oblivious execution; self-paging or fault-rate detection inside the enclave; ORAM-style access-pattern obfuscation; compilers that flatten page-level control flow. No microcode fix — it is inherent to delegating paging to an untrusted OS.

## References

- [Controlled-Channel Attacks: Deterministic Side Channels for Untrusted Operating Systems (Microsoft Research)](https://www.microsoft.com/en-us/research/publication/controlled-channel-attacks-deterministic-side-channels-for-untrusted-operating-systems/)
