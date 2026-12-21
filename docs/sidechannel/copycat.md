# CopyCat

> A deterministic single-stepping controlled-channel attack that counts the exact number of instructions executed on each SGX enclave code page to reconstruct control flow at instruction granularity.

## Mechanism

SGX leaves an enclave's page tables under untrusted-OS control, so a privileged adversary can mount a controlled-channel attack — revoking page permissions and observing page-granular fault sequences. CopyCat (Moghimi et al., USENIX Security 2020) sharpens that from page granularity to *instruction* granularity by deterministically single-stepping.

!!! note
    The enclave is interrupted after every single instruction, so the attacker can **count** how many instructions executed within a code page before control flowed elsewhere. Combining the deterministic per-page instruction count with the page-level access sequence distinguishes secret-dependent branches that diverge by as little as one instruction — even within a single cache line. The invariant: two control-flow paths through the same page execute different instruction counts, and CopyCat resolves that count *exactly* rather than statistically.

## Walkthrough

1. **Single-step.** With OS/hypervisor privilege, configure interrupts so the enclave takes an AEX after each instruction.
2. **Track page transitions.** Use page-table tricks (clearing access/permission bits) to detect when execution crosses into a different code page.
3. **Count.** Tally the instructions accumulated on the prior page.
4. **Trace.** Build a deterministic sequence of `(page, instruction-count)` pairs.
5. **Recover.** Map the trace against the known binary to reconstruct secret-dependent branch decisions.

The paper demonstrates **single-trace** key extraction against subtle bugs in up-to-date crypto libraries (e.g., nonce/scalar handling in signature schemes), recovering keys from one observation rather than averaging.

## Detection

Single-step defenses (AEX-Notify-style interrupt detection, instruction-count anomaly counters) flag the abnormally high AEX/interrupt rate single-stepping requires.

## Mitigation

Constant-time, branch-balanced crypto so control flow is secret-independent; SGX interrupt-detection mitigations. No microcode fix — it abuses the architected SGX/OS trust model.

## References

- [CopyCat: Controlled Instruction-Level Attacks on Enclaves (USENIX Security 2020)](https://www.usenix.org/conference/usenixsecurity20/presentation/moghimi-copycat)
- [CopyCat (arXiv:2002.08437)](https://arxiv.org/abs/2002.08437)
