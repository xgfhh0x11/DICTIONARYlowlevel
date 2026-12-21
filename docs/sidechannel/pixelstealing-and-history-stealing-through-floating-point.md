# Pixelstealing and history-stealing through floating-point timing side channel with SVG filters (CVE-2017-5407)

> Firefox SVG filters whose lighting math used floating point ran far slower on subnormal (denormal) operands, so per-pixel render timing leaked the color of cross-origin pixels — enabling same-origin-policy bypass and history sniffing.

## Mechanism

!!! note "Bug class / invariant"
    On many CPUs, floating-point operations on **subnormal (denormal)** values are
    dramatically slower than on normal values — timing differences reported in the
    public literature reach roughly an order of magnitude or more. SVG filters such
    as the lighting filters performed per-pixel floating-point arithmetic.

    The violated invariant: *render time must not depend on secret pixel content.*
    Here it did. By choosing filter parameters (e.g. a tiny `surfaceScale`) that
    drive intermediate values into the subnormal range for some input colors but
    not others, an attacker makes the **wall-clock time to render a pixel depend on
    that pixel's value**.

    Because SVG filters can be applied to a **cross-origin iframe**, measuring this
    timing leaks pixels the attacker is not permitted to read — a **same-origin
    policy** violation. Applied to the browser's *visited-link* coloring, the same
    primitive reveals whether a URL is in the user's history (**history sniffing**).
    This is the floating-point ancestor of the cache-based
    [Pixel Thief](pixel-thief-exploiting-svg-filter-leakage-in-firefox-and.md)
    attack, and continues Paul Stone's 2013 SVG-filter pixel-stealing line.

## Walkthrough

Conceptual reproduction from the public Mozilla bug 1336622 / CVE-2017-5407.

1. **Embed victim content.** Place a cross-origin page (or a styled visited link)
   in an iframe under the attacker page.

2. **Apply a timing-sensitive filter.** Apply an SVG filter using the
   floating-point (non-fixed-point) code path so that subnormal operands occur for
   some pixel colors.

   ```text
   <filter> ... feSpecularLighting / lighting filter with subnormal-inducing params ... </filter>
   ```

3. **Amplify and time.** Render repeatedly / stack the filter so a single pixel's
   color dominates total render time, then measure render duration with a
   high-resolution timer (e.g. via `requestAnimationFrame` cadence). Slow render
   => subnormal path => one pixel value; fast => another.

4. **Recover pixels / history.** Scan across the target region pixel by pixel to
   reconstruct cross-origin visual content, or probe visited-vs-unvisited link
   rendering to sniff browsing history.

!!! warning
    Conceptual catalogue entry; exact parameters and timing thresholds are omitted.

## Detection

- **Page heuristics:** untrusted pages applying SVG lighting filters to
  cross-origin iframes while running high-resolution render-timing loops.
- **Behavioural telemetry:** repeated forced re-renders of a filtered subtree
  synchronized to frame timing; abnormal `performance.now()` /
  `requestAnimationFrame` measurement patterns.
- Largely a browser-internal concern; host EDR has little visibility. Detection is
  best handled by browser security telemetry and content policy.

## Mitigation

- **Vendor fix (Firefox 52 / ESR 45.8, 2017):** convert the affected lighting
  filter math from floating point to **fixed-point** arithmetic, removing the
  subnormal-dependent timing entirely.
- **Restrict cross-origin filtering:** disallow SVG filters reading back
  cross-origin pixels — the structural SOP fix.
- **Timer hardening:** reduce timer resolution / add jitter to deny the
  measurement primitive.
- **History-sniffing defenses:** minimize observable differences between visited
  and unvisited link rendering.
- **Hardware note:** flush-to-zero / denormals-are-zero modes remove the
  subnormal slowdown at the FPU level, though the browser fix did not rely on this.

## References

- [Mozilla Bug 1336622 (CVE-2017-5407)](https://bugzilla.mozilla.org/show_bug.cgi?id=1336622)
- [On Subnormal Floating Point and Abnormal Timing (Kohlbrenner & Shacham, S&P 2017)](https://cseweb.ucsd.edu/~mandrysc/pub/subnormal.pdf)
- [Pixel stealing attack — Wikipedia](https://en.wikipedia.org/wiki/Pixel_stealing_attack)
