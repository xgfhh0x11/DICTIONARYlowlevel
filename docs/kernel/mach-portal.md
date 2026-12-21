# mach_portal (CVE-2016-7644)

> Ian Beer's iOS 10 exploit chain: a missing-lock use-after-free on a Mach port (`set_dp_control_port`) combined with port-name and notification bugs to seize the kernel task port (tfp0).

## Mechanism

!!! note "The invariant abused"
    XNU reference-counts Mach ports and assumes every drop of a port
    reference is serialized so the object is freed exactly once, when the
    last right disappears. `set_dp_control_port()` released a reference
    **without holding the necessary lock**, so a race could over-release a
    port — freeing it while a dangling receive/send right still pointed at
    the slot.

    That single race is the security-boundary break: a freed `ipc_port`
    whose memory the attacker can reclaim becomes a controlled object inside
    the trusted IPC layer (the
    ../primitive/use-after-free.md → fake-port pattern of
    mach-port-oriented-programming.md). mach_portal pairs this with two
    higher-level IPC trust bugs — pegged user-reference counts
    (CVE-2016-7637) that let a freed port *name* be reused to replace a
    system service's port, and spoofable dead-name notifications
    (CVE-2016-7661) that trick a root daemon into re-sending its task port to
    an attacker-controlled endpoint. Chained, they walk from an unprivileged
    app to full kernel memory access.

## Walkthrough

!!! warning "Historical, patched (iOS 10.1 era) — study only"
    Conceptual flow from the public Project Zero issue and survey. Zone
    layout and exact races are version-specific and omitted.

**1. Race the over-release.** Allocate many ports; trigger the unlocked
release on a subset so each is freed while a right still references it.

??? example "Shape of the race"
    ```text
    allocate N ports
    for ~20 victims: race set_dp_control_port  -> port over-released
    force zone GC                              -> freed slots returned
    reclaim slots with an out-of-line ports array (controlled bytes)
    ```

**2. Disclose the kernel task port address.** The reclaimed OOL ports array
sits over the dangling ports; reading it back leaks pointers (including the
host port), letting the attacker guess where the kernel task port lives — a
defeat of ../mitigation/kernel-address-space-layout-randomization.md for the
relevant region.

**3. Forge a send right to the kernel task port.** Point a dangling port's
context at the guessed kernel-task-port address and receive an OOL port that
hands back a send right to the real kernel task port.

**4. Service hijack for persistence/privilege.** Using CVE-2016-7637, reuse a
freed port name to replace `iohideventsystem` in launchd; CVE-2016-7661 then
makes the restarted `powerd` (root) reconnect to the attacker port and ship
its task port. The result is tfp0 — arbitrary kernel read/write — and a
root task port.

## Detection

- Bursts of port allocation/free followed by zone garbage collection and a
  large out-of-line ports message — the reclaim signature.
- Unexpected churn of well-known service ports (e.g. a launchd service name
  re-pointing) or daemons (`powerd`) crashing and restarting.
- Userspace sending crafted `MACH_NOTIFY_DEAD_NAME` messages to root
  processes.

## Mitigation

!!! warning "Fixed by Apple"
    Patched in the iOS 10.1 / macOS 10.12.1 timeframe: proper locking around
    the port reference drop, corrected user-reference accounting, and
    rejection of spoofed dead-name notifications.

- Serialize all port reference changes under the port lock (the root fix).
- Harden IPC trust: validate notification senders and enforce real uref
  limits.
- Type-stable, isolated port zones and pointer authentication
  (../mitigation/arm-pointer-authentication.md) raise the cost of reclaiming
  and forging port objects on later hardware.

## References

- *A survey of recent iOS kernel exploits* — Project Zero — <https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html>
- mach_portal source / writeup (Project Zero issue 965) — <https://github.com/Jailbreaks/mach_portal>
