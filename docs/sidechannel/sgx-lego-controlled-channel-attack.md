# SGX-LEGO controlled-channel attack

> A fine-grained, instruction-granularity SGX controlled-channel attack that fingerprints code inside an enclave (a "Version IDentification" attack), plus an execution-polymorphism countermeasure.

## Mechanism

In a controlled-channel attack, the untrusted OS — which manages the enclave's page tables — deliberately revokes access to enclave pages so that each enclave memory access raises a page fault the OS observes. Classic controlled channels (Xu et al.) leak access patterns at **page granularity** because the faulting address reported for an enclave is masked to the page base.

!!! note
    The broken assumption: prior controlled-channel attacks *and defenses* assumed the adversary only learns enclave accesses at 4 KiB page resolution. SGX-LEGO builds on a **single-stepping / instruction-granularity page-fault monitoring** technique (in the spirit of Van Bulck et al.'s stealthy page-table attacks) that observes the enclave's control flow at much finer resolution. With this sharper trace, the attacker can run a **Version IDentification (VID) attack** — matching the observed fine-grained access sequence against known code to identify *which* code (and version) is running inside the enclave, defeating the confidentiality the page-masking was assumed to provide.

The enclave is the secret holder; the OS is the adversary; the channel is the *sequence and timing of page faults* induced by stripping page permissions and (via the APIC-timer single-step approach) interrupting after each instruction.

## Walkthrough

High-level, per the paper (Cho et al., *Computers & Security*, Vol. 82, 2019):

1. **Strip enclave page permissions.** From the untrusted OS, clear present/execute bits on target enclave pages so accesses trap.
2. **Single-step the enclave.** Use APIC-timer interrupts (like SGX-Step; see `sgx-step-single-stepping.md`) to advance the enclave roughly one instruction at a time, collecting page-fault events at instruction granularity rather than page granularity.
3. **Build a fine-grained access trace.** Record the ordered sequence of faulting pages / control-flow transitions for the enclave's execution.
4. **Run VID.** Correlate that trace against signatures of candidate code to identify the specific code/version executing inside the enclave — leaking information the page mask was supposed to hide.

The paper's **countermeasure, SGX-LEGO**, defends via *execution polymorphism*: an automated system that **permutes the enclave's memory-access sequence at the instruction level**, so the fine-grained fault trace no longer maps deterministically to a known code signature. By randomizing the order in which memory is touched, it renders the observed controlled-channel fault sequence ambiguous (the "render fault information useless" defense strategy rather than hiding the faults).

??? example "Controlled-channel monitoring (conceptual)"
    ```text
    clear_permission(enclave_page)        # force fault on access
    loop:
      arm_apic_timer(single_step)         # interrupt ~1 instr later
      ERESUME enclave                     # advance one instruction
      on fault/exit:
        log faulting page + step index    # fine-grained access trace
      goto loop
    # offline: match trace signature -> identify enclave code/version (VID)
    ```

## Detection

- From outside: the attack is run *by* the privileged OS, so a host defender is the adversary; detection mostly matters to the enclave / attestation side.
- In-enclave or runtime signals of controlled-channel/single-stepping activity:
  - **Abnormally high enclave AEX (Asynchronous Enclave Exit) / page-fault rates** — near one exit per instruction indicates single-stepping.
  - Repeated permission revocation on the same enclave pages, or interrupt storms targeting the enclave, are hallmark controlled-channel behaviour.
  - Hardware support such as **Intel TSX** transaction aborts (used by T-SGX) or AEX-notify can let the enclave self-detect suspicious interrupt patterns.

## Mitigation

- **SGX-LEGO's execution polymorphism**: compile/instrument enclave code to permute instruction-level memory accesses, breaking the deterministic fault-trace-to-code mapping that VID relies on.
- Complementary defenses: **T-SGX / Cloak** (use TSX to hide page faults), **Déjà Vu / AEX-notify** (detect anomalous interrupts/AEX), and **self-paging enclaves (Autarky)** that take control of paging away from the OS.
- Constant-control-flow, data-oblivious enclave code minimizes the access-pattern signal a controlled channel can capture.

## References

- [SGX-LEGO: Fine-grained SGX controlled-channel attack and its countermeasure (ACM / Computers & Security 2019)](https://dl.acm.org/doi/10.1016/j.cose.2018.12.001)
- [SGX-LEGO (ScienceDirect, Computers & Security Vol. 82)](https://www.sciencedirect.com/science/article/abs/pii/S0167404818302347)
- [Van Bulck et al., Telling Your Secrets without Page Faults / Stealthy Page Table-Based Attacks (USENIX Security 2017)](https://www.usenix.org/system/files/conference/usenixsecurity17/sec17-van_bulck.pdf)
