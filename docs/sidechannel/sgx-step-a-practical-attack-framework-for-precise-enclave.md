# SGX-Step: A Practical Attack Framework for Precise Enclave Execution Control

> An open-source Linux framework that lets an untrusted host single-step an SGX enclave one instruction at a time using APIC timer interrupts and user-space page-table control.

## Mechanism

!!! note "Bug class / invariant"
    Intel SGX promises that enclave execution is confidential and tamper-resistant even
    against a malicious OS. But the OS still owns the interrupt subsystem, the local APIC,
    and the page tables that back enclave memory. SGX-Step weaponizes exactly those
    privileges. The security boundary that is "crossed" is **temporal resolution**: SGX
    leaks micro-architectural state per instruction (cache lines touched, branches taken,
    pages accessed), and the value of any side channel is proportional to how precisely the
    attacker can sample it. By driving the enclave forward exactly one instruction per
    Asynchronous Enclave Exit (AEX), the framework turns coarse, noisy traces into a clean,
    instruction-granular signal. No memory is read directly; instead the OS's legitimate
    control over time and address translation is abused to amplify every other side channel
    (Prime+Probe, page faults, port contention, branch shadowing) to single-instruction
    fidelity.

SGX-Step combines three privileged primitives, all driven from user space via a small
kernel module:

- **APIC timer single-stepping.** The local APIC timer is configured as a one-shot source
  to fire shortly after `ERESUME`. When it fires inside an enclave instruction, the CPU
  performs an AEX, saves enclave state into the SSA, and returns to a user-space handler.
- **User-space page-table mapping.** Physical pages holding the enclave's page-table
  entries and the APIC MMIO registers are mapped into the attacker process, so PTE
  Accessed/Dirty bits can be read and the timer can be re-armed without syscalls.
- **IDT control.** A custom interrupt handler is installed so the attacker regains control
  immediately on AEX, before the enclave is resumed.

## Walkthrough

High-level reproduction of the public framework (Van Bulck, Piessens, Strackx, SysTEX '17).

!!! warning "Conceptual only"
    This is the framework's published logical flow, not a runnable exploit. Real use
    requires the kernel module, a victim enclave, and careful timer calibration.

1. **Map the plumbing.** Resolve the physical addresses of the enclave's page-table entries
   and the APIC, then mmap them so PTE bits and APIC registers are reachable from user space.
2. **Create an "assist window."** Clear the Accessed bit on a page in the enclave's
   translation path. The next post-`ERESUME` instruction triggers a slow micro-code
   page-table assist (hundreds of cycles), widening and stabilizing the window in which the
   timer interrupt can land.

   ```c
   // representative fragment, not a working PoC
   *pte_for_enclave_code &= ~PTE_ACCESSED;   // force a micro-code assist
   apic_timer_oneshot(SINGLE_STEP_TICKS);    // arm a tuned one-shot
   eresume_enclave();                        // re-enter the enclave
   ```

3. **Single-step.** Resume the enclave; the timer fires inside the first instruction; AEX
   returns to the custom handler. The Accessed bit on the code page reveals whether exactly
   one instruction retired (the "did we step?" oracle), letting the attacker tune for zero-
   and multi-step events.
4. **Sample per instruction.** Between steps, run a side channel (e.g. Prime+Probe on L1, or
   inspect PTE A/D bits) to learn which cache set, page, or branch the single instruction
   touched. Repeat across the whole enclave run to recover control flow or secret-dependent
   accesses.

This precision is what later enabled or sharpened attacks such as Foreshadow, CopyCat,
Frontal, and LVI, and is the standard substrate for SGX micro-architectural research.

## Detection

- **Abnormal AEX / interrupt rate on enclave threads.** Single-stepping produces an
  enclave exit after essentially every instruction — orders of magnitude more AEXs than
  benign scheduling. Per-thread interrupt counters and `SGX_AEX` telemetry spike.
- **APIC timer reprogramming from user space.** Frequent one-shot timer arming and IDT
  manipulation by a non-privileged-looking process is anomalous.
- **PTE Accessed-bit churn.** Repeated clearing of Accessed bits on enclave-backing pages is
  a strong indicator; page-table monitoring or hypervisor introspection can flag it.
- **In-enclave detection.** AEX-Notify-instrumented enclaves can observe that they were
  interrupted before making forward progress and count consecutive single-step events.
- Wildly inflated execution time for an enclave call (many thousands of interrupts) versus
  baseline is a coarse but reliable host-side red flag.

## Mitigation

- **AEX-Notify (Intel SGX extension).** Hardware/SDK support that delivers an in-enclave
  handler on AEX, letting the enclave "constant-time prefetch" forward so that an interrupt
  no longer reliably stops it at a single instruction — collapsing the single-step oracle.
- **Interrupt-rate / single-step detection** inside trusted runtimes (counting AEXs, aborting
  on anomaly) as a defensive heuristic.
- **Constant-time, data-oblivious enclave code.** Removing secret-dependent branches and
  memory accesses denies the channel even if stepping succeeds.
- **Keep CPU microcode and the SGX SDK/PSW current**, since precise stepping is the enabler
  for transient-execution enclave attacks that also receive microcode fixes.

## References

- [SGX-Step: A Practical Attack Framework for Precise Enclave Execution Control (SysTEX '17, ACM)](https://dl.acm.org/doi/10.1145/3152701.3152706)
- [SGX-Step GitHub repository](https://github.com/jovanbulck/sgx-step)
- [AEX-Notify: Thwarting Precise Single-Stepping Attacks (USENIX Security '23)](https://www.usenix.org/system/files/usenixsecurity23-constable.pdf)
