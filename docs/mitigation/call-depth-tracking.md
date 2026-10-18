# Call Depth Tracking (RSB underflow)

> Linux Retbleed mitigation that accounts call depth per-CPU and stuffs the Return Stack Buffer before it underflows, preventing speculative returns from falling back to the attacker-poisonable BTB on Intel Skylake.

## Mechanism

!!! note "Why it works"
    The **Return Stack Buffer (RSB)** is a 16-entry hardware stack: each `call`
    pushes the return address as a prediction, each `ret` pops one. When the RSB
    is empty and a `ret` executes, the CPU **underflows** and falls back to the
    generic indirect predictor (BTB/BHB) for the return target. On affected Intel
    Skylake parts, userspace can poison that predictor, so a kernel `ret`
    speculatively jumps to an attacker-chosen disclosure gadget — this is the
    **Retbleed** class (returns mispredicted like indirect branches;
    CVE-2022-29900/29901).

    Call Depth Tracking removes the underflow. The kernel keeps a **per-CPU call
    depth account** and, before the RSB can empty, **stuffs it** with safe
    speculation-trapping entries (refilling the 16 slots, in practice triggering a
    stuff around the 12th return). With the RSB never empty on kernel returns,
    speculation never falls back to the poisonable BTB. It is implemented with
    runtime-generated **16-byte call thunks** that do the accounting then jump to
    the real call target, integrated with the retbleed return thunk (the Skylake
    "SKL thunk"/rethunk). Invariant restored: *a kernel `ret`'s speculative target
    always comes from the (trusted) RSB, never the (attacker-trained) BTB.*

## Walkthrough

Call Depth Tracking is a kernel build/boot option; you select and observe it.

**1. Build/confirm the config.**

```text
$ zcat /proc/config.gz | grep CALL_DEPTH_TRACKING
CONFIG_MITIGATION_CALL_DEPTH_TRACKING=y
# (formerly CONFIG_CALL_DEPTH_TRACKING) — off by default;
# ~5% kernel text growth, accounting thunks added per call site.
```

**2. Select the stuffing mitigation at boot.**

```text
# kernel command line:
retbleed=stuff           # use call-depth-tracking RSB stuffing
# retbleed=stuff,force    # force even on non-SKL parts (no-op otherwise)
```

**3. Verify it is active via sysfs.**

```text
$ cat /sys/devices/system/cpu/vulnerabilities/retbleed
Mitigation: Stuffing
```

`Mitigation: Stuffing` indicates the RSB-stuffing / call-depth-tracking path is
in use (vs `Mitigation: IBRS`/`Untrained return thunk` on other CPUs).

!!! warning "Skylake-specific, with a cost"
    The technique targets the Intel SKL RSB-underflow behaviour; on other CPUs it
    is a no-op and a different Retbleed mitigation (IBRS / return thunks) applies.
    It carries measurable overhead (text-size and a pathological-case penalty in
    the same ballpark as IBRS), which is why it is opt-in.

## Detection

Operational only: the `retbleed` vulnerabilities file, the
`CONFIG_MITIGATION_CALL_DEPTH_TRACKING` symbol, and the `retbleed=stuff` cmdline
indicate state. This is a defense, not an attack.

## Mitigation

(*Residual risk.*) It addresses the **RSB-underflow → BTB fallback** path for
returns only; other Spectre-v2 / speculation issues need their own fixes
([retpoline](retpoline.md), [eIBRS](enhanced-ibrs.md),
[IBPB](indirect-branch-prediction-barrier.md), and the
[return thunk](retbleed-return-thunk.md) for the untrained-return side).

## References

- LWN. *x86/retbleed: Call depth tracking mitigation.* —
  <https://lwn.net/Articles/901712/>
- LWN. *The "Retbleed" speculative execution vulnerabilities.* —
  <https://lwn.net/Articles/900917/>
- Linux kernel. *lkddb: CONFIG_MITIGATION_CALL_DEPTH_TRACKING.* —
  <https://cateee.net/lkddb/web-lkddb/MITIGATION_CALL_DEPTH_TRACKING.html>
