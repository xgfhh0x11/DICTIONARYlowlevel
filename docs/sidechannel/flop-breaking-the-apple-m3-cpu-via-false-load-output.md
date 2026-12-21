# FLOP: Breaking the Apple M3 CPU via False Load Output Predictions

> A speculative-execution attack that abuses the Apple M3/A17-generation Load Value Predictor (LVP) to make the core compute on attacker-induced wrong load values, yielding speculative type confusion and arbitrary memory reads in Safari and Chrome.

## Mechanism

!!! note "Bug class: value misprediction breaking memory-safety invariants"
    Newer Apple CPUs (M3 / A17 and later) include a **Load Value Predictor
    (LVP)** that guesses the value a load will return *before* memory actually
    responds, letting dependent instructions start early. Correctness normally
    relies on later squashing any work done on a mispredicted value. FLOP shows
    that an attacker can **train the LVP to confidently predict a wrong value**
    for a load, opening a speculation window in which the program transiently
    operates on data that violates its own safety checks. The invariant broken
    is the language/runtime guarantee that a checked value is the value used:
    the predictor supplies a *different* value than memory holds, so a bounds
    check, type tag, or pointer/integer distinction that was just validated no
    longer matches the value actually consumed. In a JavaScript engine this
    produces **type confusion** — code intended for one object operates on
    another — and in WebAssembly it lets a function run with the wrong argument
    kind (pointer where an integer was expected). Either way the attacker
    obtains a transient arbitrary-read primitive whose result is then siphoned
    out through a microarchitectural channel. The paper reports ~250 training
    loads suffice for confident misprediction, with a speculation window of up
    to ~330 cycles. FLOP is the value-prediction sibling of SLAP, which abuses
    the Load *Address* Predictor.

## Walkthrough

The predictors.fail site and the FLOP paper (Kim, Chuang, Genkin, Yarom,
USENIX Security 2025) describe the chain at a high level.

??? example "High-level reproduction (from the public paper)"
    1. **Profile the LVP.** Repeatedly execute a load that returns a stable
       value so the predictor learns to predict it with high confidence
       (~250 training iterations).
    2. **Flip the backing value.** Change the memory so the true load result now
       differs from the trained prediction, forcing a confident misprediction.
    3. **Chain a victim computation.** During the resulting speculation window,
       a security check (bounds / type tag) is evaluated against the *checked*
       value while the *predicted* (wrong) value is what flows downstream —
       producing speculative type confusion.
    4. **Build a read primitive.** In Safari's JS engine, treat one object as
       another to read out-of-bounds; in Chrome's WebAssembly, call a function
       with a pointer where an integer is expected.
    5. **Exfiltrate.** Encode the transiently read bytes into a cache/timing
       side channel and recover them after the window closes. Demonstrated
       targets included webmail inbox content, calendar events, location
       history, and credit-card fields rendered in the browser.

## Detection

!!! warning "No host-visible signature; web delivery is the practical surface"
    - **No reliable EDR/telemetry signal** exists for the microarchitectural
      step itself; the attack runs as ordinary JavaScript/WebAssembly.
    - **Browser-layer heuristics** — pages performing tight, repetitive
      value-training loops plus high-resolution timing primitives are a weak
      indicator; mainstream browsers already coarsen timers and isolate sites.
    - **Patch-state inventory** — track macOS/iOS/Safari versions; an unpatched
      device on an affected chip is the real exposure, not a runtime alert.

## Mitigation

!!! note "Vendor software/OS updates; site isolation and timer hygiene"
    - **Apple security updates** for macOS/iOS/Safari are the primary fix; there
      is no user-toggle hardware mitigation on affected chips.
    - **Browser hardening:** strict **site isolation**, cross-origin isolation
      (COOP/COEP), reduced-resolution timers, and gating `SharedArrayBuffer`
      raise the bar for the exfiltration channel.
    - **Disabling the LVP / speculation barriers** can in principle close the
      window but carry performance cost and depend on vendor microarchitectural
      controls.
    - Affected hardware spans Macs from 2022+ and iPhones/iPads from 2021+
      (M3/M4, A17 generation); mitigation tracks the OS/browser patch cadence.

## References

- [predictors.fail (FLOP / SLAP)](https://predictors.fail/)
- [FLOP — USENIX Security 2025 presentation page](https://www.usenix.org/conference/usenixsecurity25/presentation/kim-jason)
- [FLOP paper (PDF)](https://www.usenix.org/system/files/usenixsecurity25-kim-jason.pdf)
- [Phoronix — Apple CPUs affected by SLAP & FLOP](https://www.phoronix.com/news/Apple-CPU-SLAP-FLOP-Attacks)
