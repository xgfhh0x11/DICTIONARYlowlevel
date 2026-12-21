# Template Attack

> Profile a fully-controlled clone device to build per-hypothesis multivariate-Gaussian noise models, then classify a *single* victim trace by maximum likelihood — the strongest side channel in an information-theoretic sense.

## Mechanism

!!! note "Why it works"
    Earlier side-channel methods (SPA/DPA) treated noise as an enemy to be
    averaged away, requiring many traces. Template attacks invert that view:
    if you can *fully characterize* the noise, the noise itself becomes
    information. The key insight from Chari, Rao & Rohatgi (CHES 2002) is that
    the leakage at a set of time samples is well modeled as a **multivariate
    normal distribution**. For each hypothesis `k` (a key byte, an operation, a
    Hamming weight) you precompute a *template* = a pair `(m_k, C_k)`:

    - `m_k` — the **mean vector** (average trace) for that hypothesis,
    - `C_k` — the **covariance matrix** capturing how the noise at each sample
      co-varies with every other sample.

    Given one new trace `t` from the victim, the probability it came from
    hypothesis `k` is the multivariate Gaussian density:

    `p(t | k) = exp( -½ (t − m_k)ᵀ C_k⁻¹ (t − m_k) ) / sqrt( (2π)^n · |C_k| )`

    The attacker picks the `k` that **maximizes** `p(t | k)` (maximum
    likelihood). Because `C_k⁻¹` whitens the correlated noise, a single sample
    can suffice — the invariant exploited is that *the full joint noise
    distribution of leakage is a stable, learnable fingerprint of the secret*.

This requires a profiling device the attacker can program with chosen
keys/plaintexts (a "clone" of the target). It is the canonical *profiled*
attack, contrasted with the *non-profiled* DPA/CPA families.

## Walkthrough

There are two phases: **profiling** (build templates) and **matching**
(classify the victim trace).

1. **Profile.** On the clone device, run the target operation many times for
   each hypothesis and record traces.
2. **Select points of interest (POIs).** Full traces are high-dimensional, so
   reduce to the few samples carrying the most key-dependent signal (e.g. the
   largest sum-of-differences `Σ|m_i − m_j|` across hypotheses).
3. **Build a template per hypothesis** at the POIs: mean vector + covariance.
4. **Match.** Take one victim trace, evaluate every template's density, output
   the argmax.

```python
import numpy as np

# traces[k]: array (N_traces, N_poi) profiled for hypothesis k
templates = {}
for k, X in traces.items():
    m = X.mean(axis=0)                  # mean vector m_k
    C = np.cov(X, rowvar=False)         # covariance matrix C_k
    templates[k] = (m, np.linalg.inv(C), np.linalg.slogdet(C)[1])

def classify(t):                        # t: single victim trace at the POIs
    best_k, best_ll = None, -np.inf
    for k, (m, Cinv, logdet) in templates.items():
        d = t - m
        ll = -0.5 * (d @ Cinv @ d) - 0.5 * logdet   # log-likelihood (drop const)
        if ll > best_ll:
            best_ll, best_k = ll, k
    return best_k
```

??? example "Expected behavior"
    ```text
    profiling: 200 traces/hypothesis x 256 key-byte hypotheses
    POIs selected: 5 samples (peaks of inter-class variance)
    matching on 1 victim trace -> argmax log-likelihood
    recovered key byte: 0x9C   (correct)
    With well-separated templates, a *single* trace is often enough; noisy
    targets fall back to averaging the log-likelihoods over a few traces.
    ```

The same machinery generalizes to electromagnetic traces and is the basis of
modern profiled attacks (including the deep-learning variants that replace the
explicit Gaussian with a learned classifier).

## Detection

Template attacks are *passive measurement* on the attacker's side — there is no
on-target software footprint to detect. The practical "tell" is physical: an
adversary with probe/EM access and a programmable clone of the device.

## Mitigation

- **Constant-time / data-oblivious code** so leakage is independent of the
  secret (see ../mitigation/constant-time-programming.md).
- Masking and hiding (random delays, shuffling, dual-rail logic) to break the
  stable per-hypothesis distribution the templates depend on.
- Limit physical access and prevent attackers from obtaining a profilable clone.

## References

- Suresh Chari, Josyula R. Rao, Pankaj Rohatgi. *Template Attacks.* CHES 2002,
  LNCS 2535, pp. 13–28 —
  <https://link.springer.com/chapter/10.1007/3-540-36400-5_3>
- Author PDF —
  <https://secalgo.telecom-paristech.fr/Biblio%20-%20Mod%C3%A9lisation%20de%20la%20fuite%20physique?action=AttachFile&do=get&target=%5BCRR02%5D+2002+-+CHES+-+Template+Attacks.pdf>
