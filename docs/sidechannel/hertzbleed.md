# Hertzbleed

> Turn data-dependent CPU power consumption into a remote timing leak via dynamic frequency scaling — power -> frequency -> time — enabling full key extraction even from "constant-time" code.

## Mechanism

!!! note "Why it works"
    Modern x86 CPUs use **Dynamic Voltage and Frequency Scaling (DVFS)** to
    stay within power and thermal limits: when a workload draws more power, the
    processor lowers its clock; when it draws less, it boosts. Hertzbleed
    (Wang et al., USENIX Security 2022) chains three facts together:

    1. **Power depends on data.** The instantaneous power a CPU draws while
       computing depends on the operands — classically on the Hamming weight of
       values and the Hamming distance between successive values on internal
       buses and registers. Two inputs that take the same number of cycles can
       still burn different amounts of power.
    2. **Frequency depends on power.** Under DVFS, that data-dependent power
       difference makes the CPU pick a slightly different P-state / frequency.
    3. **Time depends on frequency.** Since "1 hertz = 1 cycle per second," a
       lower steady-state frequency means a fixed amount of work takes *longer*
       in wall-clock time.

    The net effect: **data-dependent power becomes data-dependent wall-clock
    time, observable remotely** — no power meter, no physical access. This
    defeats the core assumption behind constant-time cryptography, which
    guarantees a constant *cycle* count but not a constant *frequency*, and
    therefore not a constant time.

## Walkthrough

The paper's headline exploit is a chosen-ciphertext attack on **SIKE**
(a post-quantum KEM) that achieves full key extraction by remote timing. It
hinges on a quirk where carefully chosen ciphertexts drive a chain of internal
intermediate values to **anomalous zeros**, which have unusually low Hamming
weight and thus a distinctive power/frequency/time signature.

```text
Attacker (remote)                         Victim server (DVFS on)
  craft ciphertext C_i  --------------->  decapsulate(C_i)
  start timer                             ... internal values hit 0 or not ...
  measure decapsulation latency  <------  reply
  latency low  => guessed key bit = b0
  latency high => guessed key bit = b1
  repeat per key bit -> recover full SIKE private key
```

The frequency dependence can be observed directly with standard tooling on an
affected machine:

```bash
# Watch the core frequency move with workload (illustrative).
watch -n0.2 "grep MHz /proc/cpuinfo | head"

# Pin a power-distinguishable workload and observe steady-state frequency,
# e.g. with turbostat (requires msr access):
sudo turbostat --interval 1 --show Core,Bzy_MHz,PkgWatt
```

??? example "Reported facts (from hertzbleed.com)"
    ```text
    Chain:        power  ->  frequency  ->  time   (remote, no power meter)
    SIKE:         full key extraction via chosen-ciphertext remote timing,
                  despite SIKE being implemented "constant time"
    Trigger:      anomalous 0 values give a distinctive power signature
    CVEs:         CVE-2022-23823 (AMD), CVE-2022-24436 (Intel)
    Intel:        "all Intel processors are affected"
    AMD:          Zen 2 and Zen 3 confirmed vulnerable
    ```

!!! warning
    Hertzbleed is a *frequency* side channel, not a cache or branch channel.
    Constant-time programming alone does not stop it, because two code paths
    with identical instruction streams can still settle at different
    frequencies. The mitigation has to remove the *data->power* dependence or
    the *power->time* dependence.

## Detection

- Network/timing telemetry that flags input-correlated latency variation in
  cryptographic endpoints; the SIKE attack manifests as systematic latency
  differences across crafted ciphertexts.
- There is no microcode "fix flag" — Intel and AMD stated they do not plan
  microcode patches, so detection is largely at the protocol/application layer.

## Mitigation

- **Disable frequency boost** (Intel Turbo Boost / SpeedStep, AMD Turbo Core /
  Precision Boost) in BIOS or via the frequency-scaling driver. This reduces
  data-dependent frequency variation but **significantly hurts performance**
  and is explicitly described as *not* a recommended general mitigation.
- **Harden the cryptography itself:** the SIKE-specific fix is to validate,
  before decapsulation, that the ciphertext is a pair of linearly independent
  points of the correct order, which prevents the anomalous-zero condition.
  More generally, mask/blind secret-dependent intermediate values so power (and
  thus frequency) no longer correlates with the secret.
- **Web defense:** set `X-Frame-Options: deny` (or `sameorigin`) to limit
  cross-origin frequency/pixel-stealing variants.

## References

- [Hertzbleed Attack — official site](https://www.hertzbleed.com/)
- [Hertzbleed — Wikipedia](https://en.wikipedia.org/wiki/Hertzbleed)
- [AMD security bulletin AMD-SB-1038 (Frequency Scaling Timing Power Side-Channels)](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-1038.html)
