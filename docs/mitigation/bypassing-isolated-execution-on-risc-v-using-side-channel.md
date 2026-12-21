# Bypassing Isolated Execution on RISC-V using Side-Channel-Assisted Fault-Injection

> A fault-injection attack on RISC-V PMP-based TEEs (incl. Keystone) that uses side-channel information to extract working glitch parameters across devices, then faults out memory isolation to read enclave data.

## Mechanism

!!! note
    RISC-V enforces TEE isolation with **Physical Memory Protection (PMP)**:
    M-mode firmware (e.g. the Keystone security monitor) programs PMP CSRs to
    deny lower-privilege code access to the enclave's physical memory. The
    invariant a TEE relies on is that those PMP checks *always* hold for every
    access. Fault injection breaks that invariant by corrupting the execution of
    the instructions that configure or enforce PMP, so a single check is skipped
    or mis-evaluated and the protected region becomes readable.

    The practical obstacle to fault injection is finding *successful glitch
    parameters* (timing offset, glitch width/voltage) — normally a slow,
    device-specific brute-force search. Nashimoto, Suzuki, Ueno, and Homma
    (TCHES 2022) show these parameters can be **extracted from side-channel
    information under cross-device conditions**: parameters profiled on one
    device transfer to another. The side channel guides *where and when* to
    glitch, turning a needle-in-a-haystack fault search into a targeted one and
    making the PMP bypass far more practical. They validate the attack against a
    proof-of-concept PMP-based TEE and against **Keystone**, recovering data
    from protected memory, and propose a software-based countermeasure.

## Walkthrough

This is a hardware fault-injection attack on a physical RISC-V target; the steps
below describe the disclosed methodology conceptually — not a turnkey exploit.

1. **Identify the PMP enforcement window.** The security monitor sets PMP
   configuration so the enclave region is inaccessible from U/S-mode. Locate the
   code that performs the privileged access check or the PMP (re)configuration
   on context switch.

2. **Profile with a side channel.** Collect power/EM traces while the target
   exercises the PMP-protected path. Use the leakage to derive the timing and
   glitch parameters that correlate with a successful fault, exploiting that
   these parameters generalize across devices.

```text
# Conceptual: side-channel-guided parameter search vs. blind brute force
blind:    sweep (delay × width × voltage)   -> huge space, device-specific
SCA-guided: leakage pinpoints delay window  -> small, transferable space
```

3. **Inject the fault.** Apply the glitch (clock/voltage) at the profiled
   instant to corrupt the PMP check, so an access that should trap instead
   succeeds.

4. **Read protected memory.** With the check faulted, U-mode reads bytes from
   the enclave's physical region.

!!! warning
    The contribution is the *side-channel-assisted* parameter extraction that
    makes the fault reliable across devices — defeating the assumption that
    glitch parameters are unique per chip and therefore hard to find. PMP itself
    has no inherent resistance to a single faulted check.

## Detection

- Fault/glitch sensors (voltage and clock monitors) and redundancy on the PMP
  configuration/enforcement path can flag anomalous execution.
- The paper's software-based countermeasure re-checks the protection invariant
  so a single faulted check does not silently expose memory.

## Mitigation

- Apply the paper's proposed software countermeasure (redundant verification of
  the PMP-enforced access decision).
- Combine with hardware glitch detection and physically restrict attacker access
  to the device's power/clock.

## References

- [TCHES 2022(1) — Bypassing Isolated Execution on RISC-V using Side-Channel-Assisted Fault-Injection and Its Countermeasure](https://tches.iacr.org/index.php/TCHES/article/view/9289)
- [PDF — TCHES 2022(1):28–68](https://tches.iacr.org/index.php/TCHES/article/download/9289/8855/7084)
