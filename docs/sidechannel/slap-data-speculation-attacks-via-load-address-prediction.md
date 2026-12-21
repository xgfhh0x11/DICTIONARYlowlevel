# SLAP: Data Speculation Attacks via Load Address Prediction on Apple Silicon

> A speculative-execution attack that trains Apple Silicon's Load Address Predictor to mispredict, causing the CPU to speculatively compute on out-of-bounds data and leak it — demonstrated end-to-end against Safari.

## Mechanism

!!! note "Bug class / invariant"
    Recent Apple cores (M2/A15 and newer) include a **Load Address Predictor (LAP)** that
    speculates *which address* a load will target, based on observed access patterns (e.g.
    strides), and prefetches/forwards data from the predicted address before the real address
    is computed. The security invariant that breaks is that **speculation must not operate on
    data the program would never legitimately access**. When the LAP mispredicts, the core
    transiently forwards bytes from a *wrong* address and lets dependent instructions compute
    on them under speculative execution — including addresses that are out of bounds of the
    intended object. Those transient computations leave micro-architectural traces (cache
    state) that survive the rollback, forming a side channel. Unlike classic Spectre-v1, the
    attacker steers the data *address* the core speculates on, not a branch direction. This
    lets an attacker who merely shares a process/address space with a victim read data outside
    the attacker's legitimate reach. (The sibling attack **FLOP** targets the M3/A17-class
    Load Value Predictor instead, speculating on a load's *value*.)

## Walkthrough

High-level reproduction from Kim, Genkin, Yarom et al. (IEEE S&P 2025; predictors.fail).

!!! warning "Conceptual only"
    The published end-to-end PoC was a Safari exploit recovering page content. The steps
    below are the logical structure, not runnable code.

1. **Train the predictor with a stride.** Repeatedly access memory in a regular striding
   pattern so the LAP learns to predict the next address in the sequence.
2. **Steer the prediction onto a secret.** Arrange memory so the LAP's next prediction lands
   on attacker-chosen, out-of-bounds data (e.g. another web page's strings sharing the same
   allocator region after a same-process condition).

   ```text
   # representative logical flow, not runnable
   for i in stride_pattern: touch(base + i*STRIDE)   # train LAP
   # LAP now predicts base + (n+1)*STRIDE -> points at secret
   transient: x = secret_byte
              touch(probe[x * LINE])                  # encode into cache
   ```

3. **Speculatively compute on the wrong data.** When the LAP mispredicts, the core
   transiently performs computation on the secret bytes and encodes a secret-dependent index
   into a cache-based covert channel.
4. **Recover via timing.** A Flush+Reload-style probe over the channel reveals the leaked
   bytes. In the browser case, the attacker reconstructs cross-page content such as email or
   browsing data, defeating same-process web isolation.

## Detection

- **Side-channel behavioral signatures in-browser/in-process:** strided training loops
  followed by high-resolution timing probes; JIT spray plus tight cache-probe loops are
  suspicious in untrusted JavaScript.
- **Same-process cross-origin co-residency.** The Safari variant depends on victim and
  attacker pages sharing a renderer process; site-isolation telemetry that flags such sharing
  is a useful environmental signal.
- As with all transient-execution leaks, the data flow is micro-architectural and not visible
  to conventional EDR; detection is heuristic (timing-loop and predictor-mistraining patterns)
  rather than content inspection.

## Mitigation

- **Apple platform updates.** Apple's fixes involve constraining the predictor's speculative
  behavior (e.g. ensuring the Speculative Store Bypass Safe / disable bit is asserted in
  affected contexts); keep macОS/iOS/iPadOS current.
- **Strengthen browser isolation.** Full site isolation / process-per-origin removes the
  same-process precondition the Safari exploit relies on.
- **Reduce timer/channel resolution** in untrusted web contexts (coarsened timers, disabled
  shared-memory high-res timing) to raise the noise floor of the covert channel.
- **Data-oblivious handling of secrets** in sensitive code so mispredicted loads do not
  feed secret-dependent memory accesses.

## References

- [SLAP & FLOP: predictors.fail (official attack site)](https://predictors.fail/)
- [SLAP: Data Speculation Attacks via Load Address Prediction on Apple Silicon (paper PDF)](https://yuval.yarom.org/pdfs/KimGY25.pdf)
- [SLAP: Data Speculation Attacks via Load Address Prediction on Apple Silicon (IEEE Xplore)](https://ieeexplore.ieee.org/document/11023377/)
