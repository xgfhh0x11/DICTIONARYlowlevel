# SMoTherSpectre

> A speculative code-reuse attack that leaks a victim's secret-dependent branch outcome via **SMoTher** — a port-contention side channel that times execution-port contention between SMT siblings — requiring **no cache modulation** (no Flush+Reload).

## Mechanism

!!! note "Why it works"
    SMoTherSpectre (Bhattacharyya et al., CCS 2019) combines two ingredients:

    - **SMoTher — the side channel.** On an SMT core, "two co-located ... hardware
      threads of execution share execution units. Instructions that are scheduled
      to execute on the same execution port will contend for the available
      resources." By timing a sequence of port-bound instructions, "an
      unprivileged attacker process can detect whether a co-located victim process
      is running an instruction on a given port." SMoTher is *fine-grained*: it
      "detects contention based on a single victim instruction." Two victim
      sequences are **SMoTher-differentiable** if they put differing load on some
      port(s), which the attacker distinguishes with a statistical (Student's
      t-test, 95% confidence) comparison of timing distributions.

    - **Branch Target Injection — the speculation primitive.** SMoTherSpectre
      "starts at an indirect jump on the victim's usual execution path." The
      attacker uses **BTI (Spectre v2-style)** to "poison" the BTB so that when
      the victim's fetch unit requests the indirect jump target, it is steered to
      a **separate data-dependent conditional jump** inside the victim's binary —
      a *SMoTher gadget* — whose target and fall-through paths are
      SMoTher-differentiable.

    During speculation the victim "evaluates the condition and jumps to either the
    target or fall-through sequences"; the attacker times its port-bound sequence
    to infer *which* path ran, learning one bit about the victim's secret data.

!!! warning "No cache channel needed — and revert-on-misspeculation is insufficient"
    Unlike Spectre v1/v2 read-out, which relies on cache-based channels (e.g.
    Flush+Reload of a second array), SMoTherSpectre transmits through **port
    contention during the speculative window itself**. The authors stress that
    "because the transmission occurs before speculative execution ends, reverting
    side effects of speculative execution would not be sufficient as a defense."

## Walkthrough

The attack needs **two gadgets** in the victim, chained by BTI:

- **BTI gadget** — "Stores secret data into memory or a register (called the
  SMoTherSpectre target) followed by an indirect branch that can be poisoned by
  the attacker."
- **SMoTher gadget** — "A data-dependent conditional jump whose control variable
  is the SMoTherSpectre target, with SMoTher-differentiable target and
  fall-through code paths."

In the paper's example the BTI gadget loads the secret into `rdi`, a pointer
into `rax`, and does `jmp rax`; the SMoTher gadget is an `rdi`-dependent
conditional branch whose two paths contain SMoTher-differentiable sequences
(e.g. `popcnt` vs `ror`).

```text
Phase 1 (attacker):  perform Spectre-v2 BTI to poison rax's indirect jump
                     -> point speculation at the SMoTher gadget,
                     then busy-wait (nops) to ALIGN with victim speculation
Phase 2 (attacker):  time a port-bound sequence (e.g. 42x crc32 -> port 1)
                     while the victim speculatively runs the SMoTher gadget
Decode:              statistical analysis of the timing distribution -> 1 bit
                     (repeat with other gadgets to reconstruct the secret)
```

The PoC maximizes BTI success by: inserting N always-taken branches before the
indirect branch; placing branches (incl. the BTI target) at **congruent
addresses** between attacker and victim; disabling ASLR; and **evicting the
cache line holding the indirect-jump pointer** to lengthen the speculation
window. BTI success is confirmed via the PMC event
`BR_MISP_EXEC.TAKEN_INDIRECT_JUMP_NON_CALL_RET` (delta of 1 == one mispredicted
indirect jump).

??? example "Port choice and gadget abundance"
    ```text
    attacker timing seq:  42x crc32   (executes exclusively on port 1)
    victim fall-through:  crc32 seq   -> contends on port 1  => HIGH latency
    victim target path:   ops on ports 0/1/5/6 -> less contention => lower latency

    Gadget supply is large: "libcrypto from the OpenSSL library contains more
    than 12,000 readily usable gadgets." Common condition-setting instructions
    in real SMoTher gadgets: cmp, test, add, sub (cmp-jxx / test-jxx).
    ```
    Crucially, a SMoTher gadget is **not** a classic data-dependent-control-flow
    vulnerability: it connects an unrelated secret load (BTI gadget) to an
    independent compare-and-jump over that value, "making the pattern harder, if
    not entirely impossible, to eliminate."

## Detection

- Monitor **indirect-branch misprediction** PMCs (as the PoC itself does) for
  poisoning activity at hot indirect call sites.
- Anomalous co-resident threads issuing tight, single-port instruction loops
  (e.g. `crc32`/`popcnt`/`bts`) characteristic of port-contention timing.

## Mitigation

The authors enumerate existing BTI controls: **retpolines** (software), and the
hardware interfaces **IBRS, IBPB, and STIBP** "for flushing the indirect branch
predictors at the appropriate times and for not sharing them across SMT
threads." They observe these "come with a potentially severe performance impact"
and so "have been enabled only for selected system components such as the
kernel, and none of the user-space programs we have analysed make use of them."

- **STIBP / disabling SMT** directly targets the cross-sibling port-contention
  channel by preventing co-resident speculation/predictor sharing.
- **retpoline / IBRS / eIBRS** remove or restrict the BTI primitive that steers
  speculation into the SMoTher gadget.
- **IBPB** flushes the indirect branch predictor at domain switches.

## References

- [Bhattacharyya et al., "SMoTherSpectre: Exploiting Speculative Execution through Port Contention" (CCS 2019)](https://dl.acm.org/doi/10.1145/3319535.3363194)
- [arXiv:1903.01843](https://arxiv.org/abs/1903.01843)
- [SMoTherSpectre PoC (HexHive/SMoTherSpectre)](https://github.com/HexHive/SMoTherSpectre)
- See also: [Spectre-BTB](spectre-btb.md), [Execution Port Contention (PortSmash)](execution-port-contention.md)
