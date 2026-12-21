# Bypassing Isolated Execution on RISC-V with Fault Injection

> A black-box fault-injection attack that glitches RISC-V PMP enforcement to defeat TEE isolation and read an enclave's protected memory.

## Mechanism

!!! note
    A RISC-V TEE keeps secrets inside an isolated physical region enforced by
    **Physical Memory Protection (PMP)**: M-mode firmware programs PMP so that
    less-privileged code cannot touch the enclave's memory. The security
    invariant is that the PMP access check is honored on *every* access. This
    work (Nashimoto, Suzuki, Ueno, Homma — IACR ePrint 2020/1193) shows that a
    single, well-timed fault can make the processor mis-execute the instruction
    that performs or sets up the PMP check, so an access that should be denied
    succeeds — collapsing the isolation boundary.

    The distinguishing assumption is a **black-box** threat model: the attacker
    does not need detailed internal knowledge of the target and extracts the
    successful glitch parameters empirically. Once the parameters land a fault on
    the PMP enforcement path, lower-privilege code reads the protected region.
    This 2020 ePrint is the precursor to the later TCHES 2022 paper, which adds
    side-channel-assisted, cross-device parameter extraction.

## Walkthrough

A hardware fault-injection attack against a physical RISC-V target; the steps
summarize the disclosed approach rather than provide a weaponized chain.

1. **Set up the victim isolation.** M-mode firmware configures PMP so the
   enclave's physical memory is inaccessible from U/S-mode; confirm a normal
   access traps.

```text
# Expected, unfaulted behavior: U-mode load from enclave region -> access fault
load  x5, (enclave_addr)   # traps: PMP denies the access
```

2. **Search for glitch parameters (black box).** Sweep the fault timing and
   strength while repeatedly triggering the protected access, watching for the
   rare run where the access does not trap.

```text
for delay in window:
    for strength in range:
        arm_glitch(delay, strength)
        trigger_protected_access()
        if not faulted_to_trap(): record(delay, strength)  # candidate params
```

3. **Inject and read.** Re-apply a recorded parameter set so the PMP check is
   faulted, then read enclave bytes from U-mode.

```text
# Faulted behavior: the same load returns data instead of trapping
load  x5, (enclave_addr)   # PMP check skipped -> leaks protected data
```

!!! warning
    The takeaway is that PMP-based isolation is only as strong as the
    instruction stream that enforces it. A single faulted check — found even
    under black-box conditions — is enough to read protected memory. Software
    that does not redundantly re-verify the access decision has no defense
    against this.

## Detection

- Hardware voltage/clock glitch detectors and brown-out monitors on the device.
- Anomaly counters on the M-mode enforcement path; an access that should have
  trapped but did not is a high-signal indicator.

## Mitigation

- Redundantly verify the PMP-enforced access decision so one faulted check does
  not expose memory (formalized as the countermeasure in the follow-on TCHES
  2022 paper).
- Physically restrict attacker access to power/clock and add glitch sensing.

## References

- [IACR ePrint 2020/1193 — Bypassing Isolated Execution on RISC-V with Fault Injection](https://eprint.iacr.org/2020/1193)
