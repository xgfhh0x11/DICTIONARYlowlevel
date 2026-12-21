# Mach port use-after-free (port UAF)

> A dangling `ipc_port` whose lifecycle reference is mismanaged is freed while a port name still references it, then reclaimed with attacker data to forge a fake port and reach kernel read/write.

## Mechanism

!!! note
    A Mach port is represented in XNU by a kernel object, `struct ipc_port`, allocated from a dedicated zone and managed by reference counting (atomic increment/decrement of its reference field, conceptually `ip_reference` / `ip_release`). A process never touches the kernel object directly: it holds a *port name* (right) that the kernel translates to the object. The invariant being violated is "the object lives exactly as long as the rights that reference it." When a bug miscounts references — a leaked decrement, an overflow of the count to zero, or a missing lock during a teardown race — the kernel frees the `ipc_port` while a name/right still points at it. The user/kernel boundary is crossed because userspace can now act on a kernel object slot the kernel believes is gone.

## Walkthrough

High-level conceptual flow drawn from the public Project Zero survey of iOS kernel exploits:

1. Trigger the reference-counting flaw so a still-named `ipc_port` is freed, leaving a dangling object slot reachable through the port name.
2. Reclaim the freed slot by spraying attacker-controlled kernel data into the same zone/page, so the dangling name now resolves to memory whose contents the attacker chose (a "fake port").
3. Shape the fake port to look like a more powerful port type, then escalate toward arbitrary kernel read and ultimately a fake `kernel_task` port (tfp0-equivalent control).

??? example "Conceptual reclamation (illustrative only)"
    Free the named port, force zone garbage collection so the page is recycled, then spray out-of-line port arrays / data buffers to land controlled bytes in the freed `ipc_port` slot. The dangling name now reads back attacker-chosen fields.

This is a generic primitive family, not a single CVE — it underpins many historical chains (see also `voucher-swap`, `async-wake`, `v0rtex`).

## Detection

- iOS panic/crash logs referencing IPC/port teardown, zone integrity, or `ipc_port` use after free; repeated kernel panics on the same device shortly before privilege gain.
- `zone_require` / zone-pointer-validation panic strings indicate a fake-port reclamation attempt that failed validation.
- Jailbreak/exploit indicators: appearance of unexpected task ports, processes obtaining `kernel_task`-like access, integrity-check failures.
- MDM / EDR telemetry: devices stuck on outdated, known-vulnerable OS builds; unexpected crash-report volume; anomalous entitlement or sandbox escapes following a crash.

## Mitigation

!!! warning
    A reliable port UAF typically yields full kernel read/write; the only durable defense is keeping devices on a patched OS. Treat any device that achieved tfp0 as compromised at the kernel level.

- **Zone separation / `kalloc_type` and dedicated port zones** segregate `ipc_port` allocations so freed slots are far harder to reclaim with attacker-controlled objects.
- **`zone_require`** validates that pointers used as ports actually originate from the expected port zone, blocking many fake-port forgeries.
- **PAC** raises the cost of converting read/write into code execution; **PPL** protects page tables to limit post-exploitation remapping.
- **OS update guidance:** apply current iOS/macOS updates promptly; the underlying reference-counting and zone hardening ship only in updated builds.

## References

- [A survey of recent iOS kernel exploits — Project Zero](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [In-the-wild iOS Exploit Chain 2 — Project Zero](https://projectzero.google/2019/08/in-wild-ios-exploit-chain-2.html)
