# StackWarp (AMD SEV-SNP, CVE-2025-29943)

> A malicious hypervisor on an AMD Zen core can toggle an undocumented control bit governing the **stack engine** and, because that state is not correctly synchronized across the SMT sibling, deterministically manipulate the stack pointer inside an SEV-SNP confidential guest — an integrity break (fault injection), not merely a side channel, on Zen 1–5.

## Mechanism

!!! note "Why an unsynchronized stack engine breaks SEV-SNP integrity"
    AMD SEV-SNP is meant to keep a confidential VM's CPU state and memory
    integral even against a malicious hypervisor. The **stack engine** is a
    micro-optimization that tracks and folds updates to the stack pointer (`RSP`)
    so push/pop sequences need not serialize through the ALUs. StackWarp's
    finding is that this engine's enable/behavior is governed by an
    **undocumented bit in a core-scoped MSR** (reported as bit 19 of
    `0xC0011029`) and that **its state is not correctly synchronized across the
    two logical (SMT) threads of a core**. A privileged attacker controlling the
    sibling thread can flip that bit so that, when the victim SEV-SNP guest
    resumes, the engine computes a *wrong* stack pointer in a **deterministic**
    way. That deterministically warps the guest's `RSP`, redirecting where the
    guest reads return addresses and stack data — letting the hypervisor hijack
    the guest's control and data flow. Because SNP's protections assume the
    guest's register/stack computations are faithful, a deterministic fault on
    `RSP` fully undermines the integrity guarantee. The attack requires **SMT
    enabled** so the attacker can occupy the sibling core; it affects **Zen 1
    through Zen 5**, including otherwise fully patched systems.

## Walkthrough

This is a fault / integrity attack rather than a leakage channel
(contrast the ciphertext leak of [CipherLeaks](cipherleaks.md)).

??? example "Deterministic stack warp, conceptually"
    1. **Co-locate.** The malicious hypervisor schedules the victim SEV-SNP
       vCPU and pins an attacker context to its SMT sibling.
    2. **Toggle the engine.** From the sibling, the attacker writes the
       undocumented MSR bit that disables/alters the stack engine; the change
       is felt on the victim thread because the state is shared/unsynchronized.
    3. **Warp `RSP`.** On guest resume, stack-pointer computations land at an
       attacker-anticipated offset, so a return or stack access uses a
       controlled location — yielding control-flow / data-flow hijack inside the
       CVM.

!!! warning "Integrity, not just confidentiality"
    Public reporting describes end-to-end consequences including recovering an
    RSA-2048 key from a single faulty signature, bypassing OpenSSH/sudo password
    checks, and gaining in-guest code execution. This entry stays conceptual and
    does not provide offsets or a working fault recipe.

## Detection

- **Guest-side fault anomalies.** Unexplained, *reproducible* stack-pointer
  corruption — crashes, return-address faults, or signature/auth failures that
  recur deterministically rather than randomly — inside an SNP guest can
  indicate induced rather than accidental faults.
- **Host MSR telemetry.** Writes to undocumented/reserved core MSRs
  (e.g. `0xC0011029`) by the hypervisor while a confidential guest is resident
  are highly anomalous; hypervisor-integrity monitoring and attestation logs
  should flag them.
- **SNP attestation / measurement** mismatches around the affected cores.

## Mitigation

- **Disable SMT** on SEV-SNP hosts: this is reported highly effective because it
  removes the sibling-thread channel the attack needs.
- **Apply AMD's microcode/firmware fix** (CVE-2025-29943) that correctly scopes
  or synchronizes the stack-engine control so it cannot be manipulated across
  threads while a confidential VM is active.
- **Restrict / monitor MSR access** from the hypervisor and rely on remote
  attestation before trusting an SNP guest, until patched microcode is
  confirmed deployed.

## References

- [StackWarp: Breaking AMD SEV-SNP Integrity via Deterministic Stack-Pointer Manipulation through the CPU's Stack Engine (Rootsec / roots.ec)](https://roots.ec/publications/zhang2026stackwarp/)
- [New StackWarp Hardware Flaw Breaks AMD SEV-SNP Protections on Zen 1–5 CPUs (The Hacker News)](https://thehackernews.com/2026/01/new-stackwarp-hardware-flaw-breaks-amd.html)
