# SGX-Step single-stepping

> An open framework (Van Bulck et al., SysTEX 2017) that uses the local APIC timer plus user-space page-table edits to interrupt an SGX enclave after a single instruction, enabling instruction-granular interrupt-driven side channels.

## Mechanism

SGX-Step turns the *untrusted* operating system's control over interrupts and page tables into a precise execution-control primitive over a *trusted* enclave. SGX runs enclave code on the same core as the OS; whenever an interrupt fires mid-enclave, the CPU performs an Asynchronous Enclave Exit (AEX), saves enclave register state into the State Save Area (SSA), and vectors to the OS handler, after which `ERESUME` continues the enclave. SGX-Step arms the local APIC timer so the next interrupt lands *inside the very next enclave instruction*, so each AEX/ERESUME cycle advances the enclave by exactly one instruction.

!!! note
    The invariant is **a deterministic single-step oracle built from two architectural facts the OS already controls**: (1) the local APIC timer can be programmed in one-shot mode to fire after a tunable, very short interval, and (2) the page-table "accessed" (A) bit is set by hardware only when the enclave actually executes an instruction on that page. SGX-Step maps the victim's page-table entries into user space (via `/dev/sgx-step` and `/dev/mem`), clears the A-bit on the enclave's code page before each step, arms the APIC timer, then `ERESUME`s. If after the AEX the A-bit is set, exactly one instruction retired (a single-step); if it is still clear, the timer fired too early and the enclave made no progress (a *zero-step*) and must be retried. This A-bit oracle is what makes stepping *deterministic* rather than statistical, and it is the foundation for every interrupt-latency side channel layered on top (e.g. Nemesis, Frontal, CopyCat).

## Walkthrough

SGX-Step ships a kernel driver, the `libsgxstep` user library, and a benchmark app used to calibrate the timer per-CPU.

1. **Build and load the driver.** The loadable module exposes `/dev/sgx-step`, hooks the APIC timer IDT vector, and enables physical-memory access for page-table remapping.
   ```bash
   cd kernel/   && ./install_SGX_driver.sh && make clean load
   cd sdk/intel-sdk/ && ./install_SGX_SDK.sh
   ```
2. **Configure the kernel command line.** SGX-Step needs raw APIC/IDT control, e.g. `nox2apic iomem=relaxed no_timer_check nmi_watchdog=0 isolcpus=1`, so a dedicated, quiesced core runs the victim.
3. **Calibrate the timer interval.** Run the NOP-slide benchmark and tune `SGX_STEP_TIMER_INTERVAL` in `libsgxstep/config.h` until you get clean single-steps. Per the project: "Too many zero-steps indicate that you have to increase the timer interval, whereas multi-steps demand lowering the timer interval."
   ```bash
   cd app/bench/ && NUM=100 make parse
   ```
4. **Single-step the victim enclave.** For each instruction the runtime: clears the code-page A-bit, programs the APIC timer (`APIC_LVTT` selects the vector, `APIC_TMICT` is the one-shot initial count), `ERESUME`s, takes the AEX into the custom IRQ handler (the spy hook point), then re-checks the A-bit to confirm a single-step before re-arming.

??? example "Per-instruction stepping loop (conceptual)"
    ```c
    // libsgxstep: arm a one-shot APIC timer and resume the enclave.
    void single_step(void) {
        clear_a_bit(enclave_code_pte);   // A-bit set only if an insn retires
        apic_write(APIC_LVTT,  APIC_VECTOR | APIC_TIMER_ONESHOT);
        apic_write(APIC_TMICT, SGX_STEP_TIMER_INTERVAL); // CPU-specific count
        eresume();                        // -> AEX fires inside next insn
    }

    // AEX trampoline / IRQ handler (the side-channel measurement point):
    void aep_handler(void) {
        if (!a_bit_set(enclave_code_pte)) zero_step_count++;  // retry
        else { record_irq_latency(); single_step(); }         // advance 1 insn
    }
    ```
    Reported tuning: `SGX_STEP_TIMER_INTERVAL` lands roughly in the 19–255 range depending on microcode and core frequency; the first instruction after `ERESUME` is lengthened by a page-miss microcode *assist* that opens a reliable landing window for the timer.

## Detection

From inside an enclave, single-stepping is partially observable: a runtime can read the SSA's AEX counter and flag an anomalously high interrupt rate (one AEX per instruction). Constant-time control flow does not stop stepping but removes most of the *information* an attacker gains per step. Hardware/SDK mitigations such as Intel's AEX-Notify (interrupt-notification handler) let enclaves react to suspicious AEX storms.

## Mitigation

!!! warning
    SGX-Step is a *research framework*, not an exploit by itself — it is the substrate that makes precise interrupt-driven SGX side channels practical. Mitigations target the channels it enables, not the framework.

- **Eliminate secret-dependent timing/control flow** so per-instruction interrupt latency carries no secret (defeats Nemesis/Frontal-style timing leaks).
- **AEX-Notify** gives enclave code a chance to detect and resist single-stepping by trapping each asynchronous exit.
- **Reduce attacker page-table/APIC control** where the threat model allows (e.g. confidential-VM designs that move page tables out of an untrusted host), since the A-bit oracle relies on host-controlled paging.

## References

- [SGX-Step: A Practical Attack Framework for Precise Enclave Execution Control (SysTEX 2017)](https://dl.acm.org/doi/10.1145/3152701.3152706)
- [SGX-Step GitHub repository](https://github.com/jovanbulck/sgx-step)
- [SGX-Step README (build/run instructions)](https://github.com/jovanbulck/sgx-step/blob/master/README.md)
