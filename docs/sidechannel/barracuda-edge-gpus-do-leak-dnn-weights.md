# BarraCUDA: Edge GPUs do Leak DNN Weights

> Correlation electromagnetic analysis recovers the floating-point weights and biases of real convolutional neural networks running on NVIDIA Jetson edge GPUs.

## Mechanism

!!! note
    Model weights are valuable IP, and on an edge device they are processed on
    the GPU rather than a smartcard-style secure element — so they end up in the
    **electromagnetic (EM) emanations** of the chip while it computes. The
    invariant BarraCUDA exploits is that a **convolution layer is computed as a
    sequence of multiply-accumulate partial sums** of the form `acc += w_i * m_i`,
    where each `w_i` is a *fixed secret weight* and each `m_i` is an
    *attacker-known input value*. Because the secret enters the data path one (or
    a few) weights at a time, classic **Correlation Electromagnetic Analysis
    (CEMA)** applies: the attacker hypothesizes a value for `w_i`, predicts the
    leakage of `w_i * m_i` (or the running accumulator) under a **Hamming-weight
    or Hamming-distance** model, and correlates that prediction against measured
    EM traces over many random inputs `m_i`. The hypothesis that maximizes the
    correlation is the true weight. Even though a GPU runs many threads in a
    highly parallel, noisy environment, averaging enough traces recovers the
    per-weight signal — the same divide-and-conquer principle that breaks an AES
    key byte-by-byte, applied to a DNN weight-by-weight.

## Walkthrough

The target is a CNN running under NVIDIA's closed-source **TensorRT** inference
framework (fp16x2 half-precision kernels) on a Jetson edge board. The attacker
controls the inputs and has physical EM-probe access.

1. **Place an EM probe** over the GPU package of the Jetson Nano (Tegra X1,
   Maxwell, single SM) and trigger inference on chosen inputs.

2. **Collect many traces with random inputs.** Each trace is one inference with
   a fresh random input image `m`; the secret weights are constant across traces.

3. **Run CEMA per weight.** For a target weight `w_i`, enumerate candidate
   values, predict leakage of the partial-sum intermediate under HW/HD models,
   and correlate against the trace set. The peaking candidate is the weight.

4. **Walk the network.** Recover the layer's weights and bias, propagate the now
   known activations forward, and repeat layer by layer.

```text
acc = 0
for i in tap:                 # one convolution output element
    acc += w_i * m_i          # w_i secret (target), m_i attacker-known
# CEMA: argmax_w  corr( EM_trace ,  leak_model(w * m_i) )
```

??? example "Reported results"
    ```
    Devices:   NVIDIA Jetson Nano (Tegra X1, Maxwell, 1 SM); Jetson Orin Nano
    Framework: NVIDIA TensorRT (closed-source, fp16x2 half-precision)
    Method:    Correlation EM Analysis (CEMA), Hamming-weight / Hamming-distance
    Leak:      per-convolution weights AND biases of real-world CNNs
    Scale:     on the order of millions of traces (weights need fewer than
               biases); large campaigns collected ~15M traces over ~10 days
    ```

!!! warning
    This is a physical, profiled-style attack: it needs EM-probe proximity to the
    GPU and the ability to drive many inferences with chosen inputs. It is not a
    remote/software-only exploit. The half-precision floating-point layout of the
    TensorRT kernels shapes the leakage model.

## Mitigation

Treat model weights as secrets at the hardware level: physical shielding and
probe-distance controls; masking/blinding or noise injection in the inference
data path; randomizing computation order/scheduling to break the per-weight
correlation; rate-limit or detect high-volume repeated inference with attacker
chosen inputs. Conceptually, the same masking/hiding countermeasures used
against power/EM analysis of crypto apply to DNN inference.

## References

- [BarraCUDA: Edge GPUs do Leak DNN Weights (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/horvath)
- [BarraCUDA preprint (arXiv:2312.07783)](https://arxiv.org/html/2312.07783v1)
