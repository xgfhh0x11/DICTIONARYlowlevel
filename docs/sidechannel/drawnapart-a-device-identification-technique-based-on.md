# DRAWNAPART: A Device Identification Technique based on Remote GPU Fingerprinting
> Tiny manufacturing speed variations between a GPU's execution units form a stable per-device fingerprint measurable from unprivileged WebGL.

## Mechanism

!!! note "Bug class: hardware manufacturing variation as a covert identifier"
    Two GPUs of the exact same model are not physically identical: process
    variation during fabrication makes the many parallel **execution units (EUs)**
    inside a single GPU run at very slightly different speeds. These per-EU speed
    differences are stable over time and effectively random per chip, so the
    *pattern* of relative EU speeds is a fingerprint that survives across browser
    sessions. **DrawnApart** (Laor, Mehanna, Durey, Dyadyuk, Laperdrix, et al.,
    NDSS 2022) shows this signature can be read remotely from a web page.

    The boundary crossed here is **privacy / linkability**, not memory safety:
    the browser exposes enough timing precision through standard graphics APIs to
    distinguish devices that all other fingerprinting methods consider identical
    (same model, driver, OS, user-agent). DrawnApart turns a benign hardware
    quirk into a long-lived tracking identifier without any permission prompt.

## Walkthrough

High-level reproduction from the public NDSS 2022 paper and the authors' write-ups.

??? example "Conceptual WebGL fingerprinting loop"
    1. **Target individual EUs.** Issue a sequence of WebGL draw calls where each
       point is a single vertex, minimizing pipeline noise. A vertex shader is
       crafted so that the *targeted* EU runs a "stall" function whose runtime is
       highly sensitive to that EU's speed, while non-targeted EUs run a trivial
       shader that returns a constant quickly.

        ```text
        for eu in execution_units:
            shader: targeted EU -> slow stall loop
                    other EUs   -> return constant
            draw points; measure GPU time
        ```

    2. **Measure precisely.** Time each draw with the
       `EXT_disjoint_timer_query` WebGL extension (or rendering-time proxies),
       which reports GPU command duration without stalling the pipeline. Because
       a batch's time is bounded by its slowest EU, sweeping the target across
       EUs yields a per-EU timing vector — the raw trace.
    3. **Build the fingerprint.** Concatenate the traces into a fixed-length
       vector. Repeating gives a stable signature for that physical GPU.
    4. **Deep-learning embedding.** A CNN trained with a one-shot/metric-learning
       objective maps raw traces to an embedding robust to noise and drift, so
       two traces from the same device cluster together and different devices
       separate — even among "identical" machines.
    5. **Real-world tracking.** Folded into a classic browser fingerprint, the
       paper reports up to a ~67% boost to median tracking duration across 2,500+
       crowd-sourced devices.

!!! warning
    This is a privacy/tracking technique, not a data-exfiltration exploit. It
    links visits of the same device, defeating clear-cookies / incognito-style
    resets.

## Detection

- **Telemetry of timer usage:** repeated, structured calls to
  `EXT_disjoint_timer_query` combined with many tiny single-point draw calls in a
  short window are an anomalous pattern a privacy-minded browser or extension can
  flag.
- **Behavioral heuristics:** scripts that render off-screen, never display
  output, and busy-loop GPU draws purely to time them resemble a fingerprinting
  probe rather than legitimate rendering.
- **Fingerprinting-script blocklists:** anti-tracking lists and research crawlers
  (e.g. those behind privacy browsers) can identify and tag the DrawnApart
  collection script family.

## Mitigation

- **Restrict high-resolution GPU timers:** browsers can disable or coarsen
  `EXT_disjoint_timer_query` (and reduce timer resolution generally), the most
  direct defense the authors discuss.
- **Standardize/normalize WebGL behavior:** clamp scheduling so EU-level timing
  differences are not observable, or randomize EU assignment per session.
- **Permission-gate or partition WebGL** per top-level site so a fingerprint
  cannot be linked across origins; some browsers already partition state.
- **User-side defenses:** anti-fingerprinting extensions and privacy browsers
  that block or perturb WebGL timing; disabling hardware acceleration eliminates
  the channel at a usability cost.

## References

- [DRAWN APART: A Device Identification Technique based on Remote GPU Fingerprinting — NDSS Symposium 2022](https://www.ndss-symposium.org/ndss-paper/drawn-apart-a-device-identification-technique-based-on-remote-gpu-fingerprinting/)
- [Paper PDF (arXiv:2201.09956)](https://arxiv.org/pdf/2201.09956)
- [Explaining DrawnApart (amiunique blog)](https://blog.amiunique.org/an-explicative-article-on-drawnapart-a-gpu-fingerprinting-technique/)
- [WebGL EXT_disjoint_timer_query specification](https://registry.khronos.org/webgl/extensions/EXT_disjoint_timer_query/)
