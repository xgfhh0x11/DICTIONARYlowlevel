# TEEzz: Fuzzing Trusted Applications on COTS Android Devices

> A TEE-aware black-box fuzzer that drives real trusted applications *in situ* on stock Android phones — using type-aware mutation, state-aware interaction sequences, dependency resolution and state reset to reach faults that naive fuzzing cannot.

## Mechanism

!!! note "Why the boundary breaks"
    On an ARM TrustZone phone, **trusted applications (TAs)** run inside the
    secure-world TEE, isolated from the normal-world Rich Execution Environment
    (REE). The REE talks to a TA only through the GlobalPlatform-style client
    interface (sessions and `Invoke` commands marshalled across the world
    boundary). That interface is the attack surface TEEzz targets: a TA handling
    untrusted REE input — DRM, keystore, biometrics — is reachable from any
    normal-world app or compromised process, yet runs at high privilege over
    sensitive secrets. A memory-corruption or logic bug in a TA can therefore
    breach the REE→TEE trust boundary.

    Fuzzing this surface on a **commodity (COTS) device** is hard for three
    structural reasons, and each maps to an assumption that does not hold for a
    real attacker. The TA is **encrypted and opaque** (no coverage, no source);
    its command/parameter formats are **proprietary**; and its inputs are
    **value-dependent** — a buffer or handle returned by one call is required by
    the next. Flat, stateless fuzzing violates none of the TA's expectations and
    so is rejected immediately. TEEzz instead treats the *recorded interaction
    sequence* itself as the unit of fuzzing, so it can preserve structure while
    mutating, exactly as a determined attacker would. See
    [the-road-to-qualcomm-trustzone-apps-fuzzing.md](the-road-to-qualcomm-trustzone-apps-fuzzing.md)
    for an emulation-based counterpart and
    [trust-issues-exploiting-trustzone-tees.md](trust-issues-exploiting-trustzone-tees.md)
    for what TA bugs lead to.

## Walkthrough

High-level reconstruction from the public IEEE S&P 2023 paper (Busch, Machiry,
Spensky, Vigna, Kruegel, Payer); concepts only.

1. **Record real interactions.** TEEzz observes legitimate REE↔TA exchanges
   (the client-API calls a normal-world app makes) and captures entire
   *interaction sequences* as seeds — it never needs the TA's internals.
2. **Type-aware mutation.** An extensible, type-aware engine infers the rough
   structure of command parameters so mutations stay well-formed enough to be
   accepted, instead of being dropped at the first format check.
3. **State-aware fuzzing.** Because TAs are stateful, the fuzzer reasons over
   *whole sequences* rather than single messages, and **resolves
   value-dependencies at runtime** — feeding a handle or buffer produced by an
   earlier call into a later one so deep TA states are actually reached.
4. **State reset for reproducibility.** Deterministic **state-reset** mechanisms
   rebuild a TA's state from scratch, so a crash found mid-sequence can be
   reliably reproduced rather than lost to nondeterminism.

??? example "Why sequences beat single messages"
    A single mutated `Invoke` rarely reaches interesting code:

    ```
    open_session(ta)        -> sess
    cmd_init(sess, cfg)     -> ctx        # establishes TA state
    cmd_process(ctx, BLOB)               # the call actually fuzzed
    ```

    Mutating only `BLOB` while replaying the prefix keeps `sess`/`ctx` valid,
    which is what carries the fuzzer past the TA's early validation.

!!! warning "Findings, conceptually"
    Evaluated against real TAs on production Android devices, TEEzz surfaced
    previously unknown crashes and logic errors in shipping trusted applications,
    demonstrating that the in-situ, state-aware approach finds bugs that
    structure-blind fuzzing misses. The paper deliberately reports these at a
    research altitude, not as exploits.

## Detection

- **TA / TEE crash logs:** Secure-world aborts attributed to a specific TA,
  correlated with a normal-world client replaying a recorded sequence, are the
  core signal; the framework emits the reproducing interaction sequence.
- **Malformed or out-of-order commands:** Client-API traffic that reuses stale
  session/handle values or carries malformed parameters is observable to a
  TEE-side monitor or an instrumented client driver.
- **State-reset patterns:** Repeated deterministic teardown/rebuild of a TA's
  session state is itself an anomalous usage fingerprint for fuzzing campaigns.

## Mitigation

- **Validate at the TA boundary:** TA developers should rigorously check every
  REE-supplied parameter — lengths, pointers, session/handle validity, and
  command ordering — and fail closed on malformed input.
- **Robust TA state machines:** Make TA state transitions explicit and reject
  out-of-sequence commands so dependency-replay attacks cannot drive the TA into
  unexpected states.
- **Vendor patching:** Apply OEM/TEE-vendor TA updates for the disclosed issues;
  because TAs are signed and centrally distributed, fixes propagate through
  vendor secure-world updates.
- **Shift fuzzing left:** Run TEE-aware, state-aware fuzzing against TAs in
  vendor CI before release, ideally with the source/coverage that production
  attackers lack — turning a black-box hunt into a white-box one for the defender.

## References

- [TEEzz: Fuzzing Trusted Applications on COTS Android Devices (IEEE S&P 2023, author PDF)](https://sites.cs.ucsb.edu/~chris/research/doc/oakland23_teezz.pdf)
- [TEEzz (IEEE Xplore)](https://ieeexplore.ieee.org/document/10179302/)
- [HexHive/teezz-fuzzer (artifact repository)](https://github.com/HexHive/teezz-fuzzer)
- [TEEzz (EPFL Infoscience record)](https://infoscience.epfl.ch/entities/publication/cb1d00b8-08ee-428b-842c-0d010bc17dad)
