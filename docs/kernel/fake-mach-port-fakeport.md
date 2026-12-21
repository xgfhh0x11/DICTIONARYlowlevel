# Fake Mach port / fakeport

> An XNU exploitation primitive: make the kernel treat attacker-controlled memory as an ipc_port, forge a fake task port, and bootstrap it into the kernel task port (tfp0) for full kernel read/write.

## Mechanism

!!! note "Why a fake port is so powerful"
    The XNU kernel trusts `struct ipc_port` objects. If an attacker can make the
    kernel treat attacker-controlled memory as a port, that port can be turned
    into a fake *task* port and then into the kernel task port
    ([tfp0 / kernel task port](kernel-task-port.md)), yielding kernel read/write.
    It is typically reached via a dangling-port /
    [use-after-free](mach-port-use-after-free.md) or reference-counting bug whose
    freed slot is reallocated with attacker-sprayed data (out-of-line ports,
    OSData/IOSurface properties, pipe buffers) at a known address.

## Walkthrough

Conceptual reproduction drawn from public Project Zero surveys; this is a
generic technique, not a single CVE.

1. Use a bug (UAF or MIG / `ipc_voucher` reference-count error) to obtain a
   dangling Mach port pointing at freed kernel memory.
2. Reallocate that memory with controlled content (e.g. pipe buffers or
   out-of-line descriptors) so the attacker can read/write the fake `ipc_port`
   contents — sometimes via overlapping pipe file descriptors.
3. Shape the fake `ipc_port` (type, references, `kobject` pointer) so it points
   at a fake `task` struct also under attacker control.
4. Convert the fake port into a task port and use a benign accessor (e.g.
   `pid_for_task` reading the fake task's `bsd_info`) to read kernel memory in
   small chunks — bootstrapping an arbitrary read.
5. With the read primitive, locate the real kernel task / kernel `vm_map` and the
   kernel base.
6. Construct a proper fake kernel task and insert it into the process's
   `ipc_entry` table to obtain a legitimate-looking kernel task port (tfp0),
   giving full kernel read/write. Exploits using this pattern include
   [mach_portal](mach-portal.md), [async_wake](async-wake.md), and
   [voucher_swap](voucher-swap.md).

## Detection

- Conceptual / historical iOS technique. Anomalous acquisition of
  task-for-pid-0 / kernel task port by non-Apple processes.
- Zone-spray / GC indicators: large bursts of port allocations, OOL-port
  messages, IOSurface property spraying, or pipe-buffer grooming from one app.
- Crash logs / panics referencing `ipc_port`, zone corruption, or dangling-port
  frees.
- Jailbreak / post-exploit artifacts: unsigned code execution, sandbox escape,
  persistence, MDM detection of tampered/EOL devices.
- Heavy mach-voucher / port-right manipulation from untrusted apps.

## Mitigation

- Apply current iOS/macOS updates; each specific bug enabling a dangling port was
  patched by Apple — keep devices fully updated and retire EOL OS.
- Hardware/OS mitigations that defeat fake-port construction: PAC on ipc/object
  pointers, `zone_require` / kalloc zone segregation so ports cannot overlap
  controllable data, and per-zone GC hardening.
- KTRR / AMCC, KPP / KPF, and read-only kernel mappings to resist
  task-port/kernel-base tampering.
- Enforce app vetting and sandboxing; restrict untrusted app installation via
  MDM.
- Newer XNU mitigations (e.g. `ipc_kobject` integrity, safer MIG refcounting)
  that close the dangling-port and fake-task patterns.

## References

- [A survey of recent iOS kernel exploits — Project Zero](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [voucher_swap: Exploiting MIG reference counting in iOS 12 — Project Zero (Brandon Azad)](https://projectzero.google/2019/01/voucherswap-exploiting-mig-reference.html)
