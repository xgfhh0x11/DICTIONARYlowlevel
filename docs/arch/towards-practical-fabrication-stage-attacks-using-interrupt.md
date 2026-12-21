# Towards Practical Fabrication Stage Attacks Using Interrupt-Resilient Hardware Trojans

> A hardware-trojan design (IRTs) that uses interrupt/context-switch tracking to fire deterministically, making a fabrication-stage MMU exception-suppression trojan on a RISC-V CPU reliably exploitable as a privilege-escalation backdoor.

## Mechanism

!!! note "The invariant"
    A CPU hardware trojan must couple a *trigger* (a condition in the gate
    netlist) to a *payload* (a malicious microarchitectural action) at exactly
    the right cycle. The hard problem this paper identifies: on a real CPU,
    **non-deterministic context-switching/interrupt events** create race
    conditions between the trigger signal and the targeted CPU event (e.g. a
    specific memory access), so naive trojans misfire. The invariant a trojan
    needs is *deterministic alignment* of trigger and payload despite interrupts.
    **Interrupt-Resilient Trojans (IRTs)** achieve this by being aware of
    interrupt/context state, so the payload only acts at the intended moment. With
    that reliability solved, the demonstrated payload **suppresses the exception**
    the MMU would raise for a faulting store — i.e. a store to an address whose
    privilege rights do not match the CPU's current privilege state silently
    succeeds instead of trapping, breaking memory protection from below the ISA.

## Walkthrough

From the public HOST 2024 paper (arXiv:2403.10659), evaluated on the open
CVA6 RISC-V core (28nm, tape-out-ready):

1. Insert a small trojan at the fabrication/layout stage (the paper reports
   ~20 ps average added delay and preserved layout integrity).
2. The IRT tracks interrupt/context state so its trigger aligns deterministically
   with the targeted memory access despite context switches.
3. **Payload:** when triggered, suppress the MMU exception generated for a faulty
   store whose privilege rights conflict with the current privilege state — the
   illegal write is allowed.
4. **End-to-end:** an unprivileged process performs a normally-illegal store
   (e.g. into kernel-owned memory), the exception is suppressed, and the write
   lands — a deterministic local privilege-escalation primitive baked into the
   silicon.

```text
# Conceptual effect at the ISA boundary:
user mode: store [kernel_addr], value     # would normally #PageFault
trojan:    suppress MMU exception          # write silently succeeds -> LPE
```

!!! warning
    This is published academic research with open-sourced designs; treat it as a
    defensive/educational model of fabrication-stage supply-chain risk, not an
    operational recipe. The novelty is *reliability* (interrupt resilience), which
    is what makes such trojans practical.

## Detection

- Post-silicon / netlist trust verification, logic-testing and side-channel
  fingerprinting aimed at unexpected exception-suppression logic.
- Architectural self-checks that re-validate privilege on stores are bypassed by
  a below-ISA trojan, so detection must reach the hardware layer.

## Mitigation

- Trusted fabrication and split-manufacturing; layout/GDSII verification against
  the trusted netlist to catch fabrication-stage insertions.
- Redundant/independent privilege checks and runtime integrity monitors reduce
  the value of a single suppressed exception.

## References

- [Towards Practical Fabrication Stage Attacks Using Interrupt-Resilient Hardware Trojans (arXiv:2403.10659, HOST 2024)](https://arxiv.org/abs/2403.10659)
- [HOST 2024 publication (PDF)](https://angelosk.github.io/Papers/2024/HOST2024_publication.pdf)
