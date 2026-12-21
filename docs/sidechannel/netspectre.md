# NetSpectre (remote cache/prefetch leak)

> The first fully **remote** Spectre v1 attack: with no attacker-controlled code on the victim, mistrain a bounds check over the network and exfiltrate the speculatively-accessed secret through a remote Evict+Reload cache channel (~15 bits/hour) or an AVX power-state channel (~60 bits/hour).

## Mechanism

!!! note "Why it works"
    Classic Spectre v1 requires the attacker to run code on the victim to *time*
    a cache state. NetSpectre removes that requirement by splitting the attack
    into two **gadgets that already exist in the victim's network-reachable code**
    and reading the channel through **network response timing**.

    - **Leak gadget:** a Spectre v1 bounds-check-bypass gadget. The attacker sends
      many in-bounds requests to train the branch predictor, then one
      out-of-bounds index. The CPU speculatively reads `array[secret_index]` and
      uses the secret byte to touch a second buffer (or toggle a microarch state),
      leaving a measurable footprint even though the architectural result is
      squashed.
    - **Transmit gadget:** converts that microarchitectural footprint into a
      timing difference the attacker can observe **over the network**. NetSpectre
      uses two:
        - **Remote Evict+Reload (cache):** the secret bit decides whether a
          specific memory location is cached; the attacker evicts it remotely and
          measures the victim's response latency on a later access.
        - **AVX (cache-free):** the AVX2 unit powers down when idle and takes
          extra cycles to "warm up." A speculative AVX instruction gated on the
          secret bit changes the latency of a subsequent AVX operation, which
          shows up in the response time.
    - **Amplification:** a single network measurement is far too noisy. The
      attacker **repeats the measurement thousands of times** and averages,
      pulling a sub-nanosecond microarchitectural difference out of millisecond
      network jitter.

    The same primitive with "weaker gadgets which do not leak actual data" lets
    the attacker break remote ASLR.

## Walkthrough

The attacker only sends network packets; all execution happens in the victim's
own (vulnerable) request handler.

```text
Phase 1 — Mistrain:   send N requests with in-bounds index  -> trains predictor
Phase 2 — Leak:       send 1 request with out-of-bounds index
                      -> victim speculatively reads secret, runs transmit gadget
Phase 3 — Measure:    probe the channel and time the response
Repeat Phases 1-3 thousands of times, average -> recover one secret bit
```

Pseudocode for the remote measurement loop (attacker side):

```c
// Conceptual NetSpectre attacker loop (no code runs on the victim).
for (int bit = 0; bit < secret_bits; bit++) {
    reset_channel_state_remote();          // remote evict, or let AVX power down
    for (int i = 0; i < TRAIN; i++)
        send_request(in_bounds_index);     // mistrain the bounds-check branch
    send_request(oob_index_for(bit));      // trigger speculative secret access
    uint64_t t = time_probe_response();    // network round-trip time
    accumulate(bit, t);                    // average over many repetitions
}
// threshold the averaged latencies -> reconstruct the secret bits
```

Reported leakage rates from the paper:

```text
channel                         leak rate
-----------------------------   ----------------
Remote Evict+Reload (cache)     ~15 bits / hour
AVX power-state (cache-free)    ~60 bits / hour
```

!!! warning
    NetSpectre is *slow* — tens of bits per hour — and demands a stable,
    low-jitter path plus a usable leak+transmit gadget in the victim's exposed
    code. It is a feasibility result (verified in LANs and between Google Cloud
    VMs), not a fast exfiltration tool.

## Mitigation

- Apply Spectre v1 defenses in network-facing code: `lfence` (or equivalent
  speculation barriers) after bounds checks, index masking, and avoiding
  secret-dependent memory access under speculation.
- Reduce timing-channel signal: add jitter, rate-limit, or coarsen
  network-observable timing so amplification becomes impractical.
- Keep AVX/SIMD power-state behavior off the secret-dependent path.

## References

- [NetSpectre: Read Arbitrary Memory over Network (arXiv:1807.10535)](https://arxiv.org/abs/1807.10535)
- [NetSpectre — ESORICS 2019 (Springer)](https://link.springer.com/chapter/10.1007/978-3-030-29959-0_14)
- [NetSpectre paper PDF (martinschwarzl.at)](https://martinschwarzl.at/media/files/netspectre.pdf)
