# Software Mitigation of RISC-V Spectre Attacks (Spectre-BTI / Spectre-RSB on BOOM)

> Speculation-based Spectre-BTI and Spectre-RSB attacks work on the open RISC-V BOOM core just as on x86, and can be blunted with low-overhead compiler-inserted fences — including the first proposed software mitigation for Spectre-RSB.

## Mechanism

!!! note "Bug class: speculative control-flow redirection on a RISC-V out-of-order core"
    The Berkeley Out-of-Order Machine (BOOM) is a high-performance RISC-V core with the same speculative predictors that make x86 vulnerable to Spectre. Two predictor structures matter here:

    - **Branch Target Buffer (BTB):** caches indirect-branch targets. If an attacker can train the BTB (Spectre-BTI / branch-target injection), an indirect `jalr` in the victim can speculatively jump to an attacker-chosen gadget before the real target resolves.
    - **Return Address Stack / Return Stack Buffer (RAS/RSB):** predicts the target of `ret`. On underflow or mismatch (Spectre-RSB) the predicted return address can be steered to a gadget.

    In both cases the security boundary is crossed *transiently*: the core executes instructions down a mispredicted path, those instructions touch secret-dependent memory, and the resulting cache footprint survives the squash. A cache side channel (e.g. Flush+Reload) then reads the secret architecturally. The invariant broken is that **a misprediction must leave no observable trace** — on a real predictor it does. The paper shows ISA openness does not grant immunity; the same micro-architectural contract is violated on RISC-V.

## Walkthrough

??? example "High-level conceptual reproduction (arXiv:2206.04507, Bălucea & Irofti)"
    Conceptually the authors mirror the classic x86 methodology on a BOOM softcore and then neutralize it in the toolchain:

    1. Build a victim with a vulnerable indirect call (Spectre-BTI) or a return-prediction gadget (Spectre-RSB).
    2. Mistrain the BTB/RAS so the core speculatively reaches a gadget that loads `secret`-indexed memory into a probe array.
    3. Recover the leaked byte through a timing channel over the probe array.
    4. **Mitigation phase:** insert a RISC-V speculation `fence` at the security-critical control-flow point so the core cannot speculate past it; wire this into the **LLVM** backend so it is applied automatically rather than by hand.

    For Spectre-RSB the paper introduces (to the authors' knowledge) the first software mitigation, conceptually preventing the mispredicted return from reaching a usable gadget. No weaponized gadget chain is reproduced here.

## Detection

!!! warning "Transient attacks are hard to catch at runtime; lean on the side channel and build provenance"
    - **Cache side-channel telemetry:** the data exfiltration step still needs a covert channel. High-resolution L1/LLC miss anomalies, or Flush+Reload-style probe loops, are the observable tail (see flush-reload, prime-probe).
    - **Branch-mistraining workloads:** dense, repetitive indirect-branch or return mispredictions on one address (visible via RISC-V hardware performance counters for BTB/RAS mispredicts where exposed).
    - **Build-time provenance:** binaries compiled without the speculation-fence pass are the primary risk indicator for a defended RISC-V fleet.

## Mitigation

!!! note "Compiler-inserted speculation barriers; hardware fixes still prototype-stage"
    - **Adopt the paper's LLVM passes** that insert RISC-V `fence`-style speculation barriers at vulnerable indirect calls and returns, covering both Spectre-BTI and Spectre-RSB.
    - **Apply fences narrowly** at security-critical control-flow edges to keep the measured overhead low rather than fencing globally.
    - **Track upstream hardware mitigations:** the authors note RISC-V hardware defenses existed only as prototypes, so software mitigation is the deployable option until silicon ships predictor-isolation/flushing features.
    - General Spectre hygiene (constant-time secret handling, avoiding secret-dependent memory indexing) reduces exploitable gadgets regardless of ISA.

## References

- [Software Mitigation of RISC-V Spectre Attacks (arXiv:2206.04507)](https://arxiv.org/abs/2206.04507)
