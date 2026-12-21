# CrossLine (AMD SEV)

> A malicious hypervisor relabels its own VM with the victim's ASID and executes briefly before the expected crash, using the victim's encryption key to decrypt or operate on encrypted memory — breaking SEV's "security-by-crash" isolation.

## Mechanism

AMD SEV encrypts each guest's memory under a VM Encryption Key (VEK) that the AMD Secure Processor (AMD-SP) selects by **Address Space Identifier (ASID)**. The ASID also tags cache lines and TLB entries. SEV's design assumed that if the hypervisor ran a VM under the *wrong* ASID, the first instruction fetch would decrypt to garbage and the VM would immediately triple-fault — "security by crash." But the hypervisor controls ASID assignment, the VMCB, and the nested page tables (NPT).

!!! note
    SEV uses the ASID as the *sole* access-control token across the memory hierarchy, yet never authenticates that a running VM is entitled to its ASID. CrossLine exploits the brief, fully attacker-controlled execution window **before** the triple fault: the attacker launches its own VM, swaps the VMCB ASID field to the victim's ASID, sets up NPT and nRIP so exactly one controlled action runs, and resumes. That single action now executes under the victim's VEK. The invariant SEV relies on — "wrong ASID ⇒ instant useless crash" — is false because one instruction's worth of correct, victim-keyed execution leaks before the crash, and it can be repeated and steered.

## Walkthrough

The common setup, then two variants.

1. **Launch attacker VM** with its own ASID.
2. **On VMEXIT, relabel** the VMCB ASID field to the victim's ASID.
3. **Shape execution** via NPT entries and nRIP so only a controlled fetch/instruction runs.
4. **VMRUN** and capture the result from the exit before the VM faults.

??? example "CrossLine V1 — decrypting via the page-table walk"
    No victim instruction is executed; the hardware page-table walker does the decryption.

    - Clear Present bits in the attacker's NPT so a nested page fault is forced.
    - Remap the attacker's `gCR3` onto the victim's target page; use nRIP bits 47-39 to pick which 8-byte block the walk loads.
    - Switch ASID to the victim's, resume. The walk decrypts the target block under the victim's VEK, and the decrypted value surfaces as the faulting address in `EXITINFO2`.
    - **Constraint:** recovered data must look like a valid PTE (Present=1, reserved bits clear). Page tables always qualify; the paper estimates ~1–6.5% of application binary bytes happen to satisfy the format.
    - **Speed:** ~39.58 ms per 4 KB page on SEV; ~2.0 ms per 8-byte block on SEV-ES after optimization.

??? example "CrossLine V2 — encryption/decryption oracle by executing a victim instruction"
    Builds on V1 to read/write arbitrary plaintext.

    - Use V1 to recover the victim's page tables and locate a `mov (%reg1),%reg2` load (or a store for an encryption oracle).
    - Map the victim's `gCR3`, the four page-table levels, and the instruction page into the attacker NPT; set nRIP to the instruction and point `reg1` at the target address.
    - Resume: the instruction loads victim plaintext into `reg2`, exposed at VMEXIT. Repeat per 8-byte block (~113.6 ms per 4 KB decrypt; ~104.8 ms encrypt).

!!! warning
    Demonstrated on an AMD **EPYC 7251**. On **SEV-ES**, V1 still works (by reusing the victim's VMSA), but V2 is blocked because RIP lives in the integrity-protected, encrypted VMSA. On **SEV-SNP**, the Reverse Map Table (RMP) ownership check prevents V1 as a side effect.

## Detection

CrossLine requires no I/O with the victim and works even while the victim is paused or powered down, so the victim cannot observe it. On SEV-ES the attacker only perturbs `CR2` and can scrub traces with a follow-up nested page fault — there is no clean in-guest detection signal.

## Mitigation

- **SEV-SNP**: the Reverse Map Table enforces page ownership, defeating the V1 page-table-walk primitive.
- Root causes flagged to AMD: missing ASID authentication, no triple-fault reporting, and a VMSA integrity check bound only to a physical address rather than to the VMCB.

## References

- [CrossLine: Breaking "Security-by-Crash" based Memory Isolation in AMD SEV — arXiv 2008.00146 (HTML)](https://ar5iv.labs.arxiv.org/html/2008.00146)
- [arXiv abstract](https://arxiv.org/abs/2008.00146)
