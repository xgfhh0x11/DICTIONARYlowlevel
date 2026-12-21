# Leaky DNN: Stealing Deep-Learning Model Secret with GPU Context-Switching Side-Channel

> When attacker and victim share a GPU, the **context-switching penalty** the GPU scheduler incurs leaks a timing fingerprint of the victim's neural-network execution — enough to reconstruct the model's layer composition and hyperparameters. The prototype is named **MosConS**.

## Mechanism

!!! note
    A GPU time-shares its execution resources between concurrent contexts. Each
    time the scheduler switches from one context to another, it pays a
    **context-switch penalty** (saving/restoring state, pipeline/cache effects)
    that lengthens the switched-in kernel's observed execution time. The
    invariant Leaky DNN exploits: that penalty is **data-/workload-dependent and
    observable by a co-resident context**. As a victim DNN executes its sequence
    of layers — each a distinct GPU kernel with its own duration and resource
    profile — an attacker kernel running on the same GPU experiences a
    *structured pattern* of context-switch-induced timing variation. That pattern
    is a side-channel trace of the victim's per-layer execution boundaries, from
    which the network's **architecture** (layer types/order and hyperparameters
    such as dimensions and batch size) can be inferred — without ever reading the
    victim's weights or memory.

## Walkthrough

High-level, drawn from the DSN 2020 paper.

1. **Co-residency.** Attacker and victim train/infer on the **same shared GPU**;
   the attacker can launch its own GPU kernels but cannot read victim memory.

2. **Probe the context-switch penalty.** The attacker runs lightweight timing
   kernels and measures execution-latency variation induced by switching with
   the victim's kernels, yielding a time series correlated with victim layer
   activity.

```text
victim DNN: [conv][relu][pool][conv]...   (sequence of GPU kernels)
attacker:   probe-probe-probe-...         (measures context-switch penalty)
            -> trace of layer boundaries & durations
```

3. **Infer the architecture (MosConS).** The collected timing sequence is fed to
   **LSTM-based inference models** that learn temporal patterns in the
   context-switch penalty and predict the layer sequence and hyperparameters.

4. **Recover the structural secret.** The output is a reconstruction of layer
   composition and hyperparameters — the model's *structural* IP — which can
   bootstrap further model-extraction or adversarial attacks.

??? example "Reported scope (DSN 2020)"
    ```
    Attack:    Leaky DNN / prototype "MosConS"
    Channel:   GPU context-switching penalty (timing)
    Threat:    attacker co-resident on the same GPU as victim DNN
    Recovers:  layer composition, hyperparameters / network architecture
    Method:    LSTM-based sequence inference over timing traces
    ```

## Detection

- The attack is a **timing side channel** with no architectural footprint in the
  victim; expect **no direct host signal** from the leak itself.
- Hunt for the precondition: **untrusted tenants co-scheduled** on the same
  physical GPU as sensitive training/inference workloads.
- Behavioral red flag: a tenant launching streams of tiny, repetitive timing
  kernels whose only purpose appears to be measuring scheduling latency rather
  than doing useful compute.

## Mitigation

- **Eliminate GPU co-residency** for sensitive models: dedicate a GPU per tenant,
  or use hardware partitioning (e.g., MIG-style spatial partitioning) so
  distrusting workloads do not share the scheduler/cache.
- **Obfuscate model structure** at the architecture level — e.g., inserting
  dummy layers/operations, fusing or reshaping kernels, or randomizing execution
  order — to break the per-layer timing signature (the paper and follow-on work
  such as obfuscation tools discuss this direction).
- **Scheduling randomization / batching** to blur context-switch timing patterns.
- Treat DNN architecture as a confidential asset and avoid exposing it to
  co-tenant inference in multi-tenant GPU clouds.

## References

- [Leaky DNN: Stealing Deep-Learning Model Secret with GPU Context-Switching Side-Channel (IEEE/IFIP DSN 2020, IEEE Xplore)](https://ieeexplore.ieee.org/document/9153424/)
- [Paper PDF (UC Irvine)](https://faculty.sites.uci.edu/zhouli/files/2020/05/dsn2020.pdf)
- [Talk (DSN 2020, YouTube)](https://www.youtube.com/watch?v=M_F7khOLZ7A)
