# HammerScope

> Turn Rowhammer into a power side channel: because the number of bit flips correlates with instantaneous DRAM power, counting flips lets an attacker *measure* memory activity — to break KASLR, build a covert channel, or fingerprint websites.

## Mechanism

!!! note "Flip count is a proxy for DRAM power / activity"
    HammerScope's observation is that Rowhammer bit-flip behaviour **strongly
    correlates with the memory unit's instantaneous power consumption**. Power, in
    turn, tracks how busy the memory is. So by repeatedly hammering and counting
    the resulting flips, the attacker obtains a software-only *measurement* of DRAM
    power — and therefore of memory activity — without any external instrumentation
    or privileged power-monitoring interface (the kind that defenses like RAPL
    restriction try to remove).

    This converts Rowhammer from a corruption tool into a **sensor**: it reads out
    a physical quantity (power/activity) that itself leaks secrets.

It builds on [Rowhammer](rowhammer.md) and [memory templating](memory-templating.md)
(you need known flippable cells to use as the sensor).

## Walkthrough

**1. Calibrate the sensor.** Find cells whose flip rate responds to memory
activity/power; these become the readout.

```text
[*] template region, select cells whose flip-count tracks activity
```

**2. Sample activity.** Hammer and count flips over a window to estimate
instantaneous memory power / activity.

```text
sample():
    hammer(window)
    return count_flips()    # proxy for DRAM power -> activity
```

**3. Run a leakage attack.** The paper demonstrates three:

??? example "Demonstrated attacks (CCS 2022)"
    ```text
    1. Break KASLR        - distinguish memory activity tied to kernel layout
    2. Covert channel     - amplify Spectre leaks into a transmit channel
    3. Website fingerprint - classify browsing by its memory-activity profile
    ```

!!! warning "Bypasses removal of explicit power interfaces"
    Defenses that disable software power meters (e.g. restricting RAPL) do not
    help here — HammerScope *reconstructs* the power signal from Rowhammer flip
    counts, so the side channel survives the removal of the obvious telemetry.

## Mitigation

- **TRR / increased refresh / ECC** suppress or correct the flips the sensor
  depends on.
- **Deny untrusted code reliable hammering** (cache/access restrictions),
  removing the measurement primitive.

## References

- Cohen, Tharayil, Haenel, Genkin, Keromytis, Yarom, et al. *HammerScope: Observing DRAM Power Consumption Using Rowhammer.* ACM CCS 2022 — <https://dl.acm.org/doi/10.1145/3548606.3560688>
- Oren Lab. *HammerScope.* — <https://orenlab.sise.bgu.ac.il/p/HammerScope>
