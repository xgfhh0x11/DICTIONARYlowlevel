# Branch Privilege Injection (Spectre v2 hardware bypass)

> Exploit a race between Intel's *asynchronous* branch-predictor updates and privilege transitions (BPRC) to inject user-mistrained predictions tagged as kernel — reviving Spectre-BTI on hardware that was "fixed" for six years. CVE-2024-45332.

## Mechanism

!!! note "Why it works"
    Intel's defenses against [Spectre-v2 / branch target injection](../kernel/spectre-v2-branch-target-injection.md)
    (eIBRS, IBPB) rely on the predictor **tagging** entries with the privilege domain
    that created them, so a user-mistrained prediction can't fire in the kernel.

    The flaw: branch-predictor updates on Intel are **asynchronous to the instruction
    stream** — an update can still be *in flight* (delayed tens to hundreds of cycles)
    while the core changes privilege. If a prediction is *computed* in user mode but
    *commits to the predictor after* the `syscall`/interrupt transition, it is
    **mislabeled with the new (kernel) privilege**. This is a **Branch Predictor Race
    Condition (BPRC)**: insufficient synchronization between the predictor and the
    instruction stream across a security-critical boundary.

    The same race defeats the **IBPB barrier**: an update in flight *during* the
    barrier survives the flush, so the supposedly-invalidated prediction persists.

    Net effect — **Branch Privilege Injection (BPI)**: an unprivileged attacker injects
    arbitrary indirect-branch predictions that the predictor believes were made by the
    kernel, restoring full cross-privilege Spectre-BTI. BPRC has three variants,
    breaching user↔kernel, guest↔hypervisor, and across the IBPB barrier.

It rides on the same machinery as [BTB poisoning](branch-target-buffer-poisoning.md)
and [indirect branch predictor mistraining](indirect-branch-predictor-mistraining.md);
the novelty is the *timing race*, not the gadget.

## Walkthrough

The COMSEC PoC leaks arbitrary kernel memory at **~5.6 KiB/s** on Raptor Cove
(13th-gen) under fully-mitigated Ubuntu 24.04.

**1. Confirm exposure.** BPRC affects Intel from ~9th gen (Coffee Lake Refresh)
onward; the IBPB-bypass variant reaches back to 7th gen (Kaby Lake). AMD and Arm
parts were reviewed and reported **not** affected.

```bash
# Is a fixing microcode loaded? (post-fix microcode + kernel bits required)
grep -i 'spectre v2' /sys/devices/system/cpu/vulnerabilities/spectre_v2
dmesg | grep -i microcode
```

**2. Win the race.** Train an indirect branch in user mode so its predictor update
is still in flight, then immediately cross into the kernel (`syscall`) so the update
lands tagged as kernel privilege.

```text
user:  train indirect branch -> predictor update enqueued (async)
user:  syscall                -> privilege flips to kernel
core:  in-flight update commits  ==> prediction now labeled KERNEL
kernel: indirect branch mispredicts to attacker-chosen gadget
```

**3. Speculate through a kernel gadget and exfiltrate** via a cache covert channel
(see [Flush+Reload](../sidechannel/flush-reload.md)), the same disclosure primitive
as classic Spectre-v2.

??? example "Reported end-to-end results (COMSEC)"
    ```text
    target:   up-to-date Linux, default mitigations ON
    CPUs:     six generations of Intel (Coffee Lake R .. Raptor Lake)
    leak:     arbitrary kernel memory @ ~5.6 KiB/s on Raptor Cove
    barrier:  IBPB-bypass variant defeats the IBPB flush
    ```

!!! warning "Race timing is microarch-specific"
    The window between predictor-update enqueue and commit varies by core and
    workload; the exploit must shape the pipeline (serializing/dispatch pressure) to
    keep the update in flight across the transition. Numbers above are the authors';
    don't assume they transfer to other steppings.

## Detection

- A correctly-patched system reports the appropriate string in
  `/sys/devices/system/cpu/vulnerabilities/spectre_v2`; absence of the fixing
  microcode indicates exposure.

## Mitigation

- **Intel microcode update** is required for full mitigation (reported overhead up to
  ~2.7% on Alder Lake); software-only mitigations were measured at ~1.6–8.3% across
  generations. Disclosed under embargo until 2025-05-13.

## References

- S. Wiebing, A. Sanna, K. Razavi et al. *Branch Privilege Injection: Compromising
  Spectre v2 Hardware Mitigations by Exploiting Branch Predictor Race Conditions.*
  USENIX Security 2025 — <https://comsec.ethz.ch/wp-content/files/bprc_sec25.pdf>
- COMSEC project page — <https://comsec.ethz.ch/research/microarch/branch-privilege-injection/>
- CVE-2024-45332 — <https://ubuntu.com/security/CVE-2024-45332>
