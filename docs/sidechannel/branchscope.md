# BranchScope (directional predictor attack)

> Infer the taken/not-taken direction of a victim's conditional branch by colliding with it in the shared **directional** branch predictor (the PHT), recovering secret-dependent control flow.

## Mechanism

!!! note
    A branch predictor has two parts: the **Branch Target Buffer (BTB)**, which
    predicts *where* an indirect branch goes, and the **directional predictor**
    — typically a **Pattern History Table (PHT)** of 2-bit saturating counters —
    which predicts *whether* a conditional branch is taken. Earlier branch
    side channels (e.g. Jump-over-ASLR) attacked the BTB; BranchScope is the
    first fine-grained attack on the **directional** predictor. The invariant:
    PHT entries are **shared between sibling logical cores / contexts** and are
    indexed by branch address (and history). If the attacker's branch maps to
    the **same PHT entry** as a victim conditional branch, the victim's
    taken/not-taken outcome biases the shared counter. The attacker first forces
    the counter into a known state, lets the victim execute the secret branch,
    then **measures whether its own branch is now predicted taken or not** (via
    misprediction timing), reading out the victim's branch direction — and hence
    a secret bit driving that branch.

## Walkthrough

The attacker and victim share the directional predictor (e.g. SMT siblings, or
time-sliced on one core), and the attacker knows/forces a PHT collision.

1. **Prime the PHT entry** to a known counter state by repeatedly executing a
   colliding branch with a fixed direction.

2. **Let the victim run** the secret-dependent conditional branch once; its
   outcome nudges the shared 2-bit counter.

3. **Probe** by executing the attacker branch and timing whether it was
   predicted correctly — a misprediction reveals how the victim moved the
   counter:

```c
// Probe one PHT entry: misprediction latency reveals the victim's direction.
static inline int branch_mispredicted(int cond) {
    unsigned long t0 = rdtscp_serialize();
    if (cond) asm volatile("nop");        // colliding conditional branch
    unsigned long t1 = rdtscp_serialize();
    return (t1 - t0) > MISPREDICT_THRESHOLD;   // slow => mispredicted
}
```

??? example "Expected behavior"
    ```
    Target:     directional predictor (PHT of 2-bit counters)
    Leak:       taken/not-taken direction of a victim conditional branch
    Sharing:    PHT shared across SMT logical cores / contexts
    Use cases:  break ASLR-style randomization, recover crypto key bits,
                attack SGX enclave control flow
    Signal:     branch-misprediction timing on a colliding attacker branch
    ```

## Detection

Performance-counter monitoring of abnormal branch misprediction rates on a
sibling thread; generally low-fidelity. Defenses are preventive.

## Mitigation

Disable SMT for sensitive workloads; flush/partition the branch predictor on
context switch and enclave entry; constant-direction (branchless) code for
secret-dependent decisions; oblivious/data-independent algorithms.

## References

- [BranchScope: A New Side-Channel Attack on Directional Branch Predictor (ASPLOS 2018)](https://www.cs.ucr.edu/~nael/pubs/asplos18.pdf)
