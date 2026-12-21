# v0rtex (CVE-2017-13861)

> Siguza's IOSurface Mach-port over-release UAF, reallocated via an IOSurface property spray into a fake port to reach kernel R/W and tfp0 on iOS 10.x and earlier.

## Mechanism

!!! note
    `IOSurfaceRootUserClient::s_set_surface_notify()` drops **one extra reference** on
    a user-supplied Mach port. The invariant broken is the IPC port reference-count
    contract: the userland handle should keep the port alive for as long as the process
    holds a right. The over-release lets the kernel free the `ipc_port` while a still-valid
    userland name continues to point at the freed zone slot. That dangling-but-named port
    is a classic [Mach port use-after-free](mach-port-use-after-free.md): once the slot is
    reclaimed with attacker bytes, the kernel parses a structure the attacker controls as
    if it were a real port.

## Walkthrough

High-level, from Siguza's public writeup and the Project Zero survey. Conceptual stages
only — no offsets or gadgets.

1. **Groom and spray.** Allocate a large field of Mach ports so the target port sits in a
   predictable region of the port zone (see [heap grooming / feng shui](../primitive/heap-grooming-feng-shui.md)).
2. **Over-release.** Invoke the vulnerable IOSurface notify path to drop the extra
   reference, freeing the target `ipc_port` while a userland name still refers to it.
3. **Free neighbours + force GC.** Free the surrounding ports on the page, then force zone
   garbage collection (`mach_zone_force_gc`) so the freed page is released back for reuse
   by a different zone.
4. **Reclaim via IOSurface property spray.** Reallocate the page by setting IOSurface
   properties whose values deserialize into `OSString`/`OSData` buffers of the right size,
   filling the freed slot with a controlled byte pattern — a
   [fake Mach port](fake-mach-port-fakeport.md). See [iosurface-property-spray](iosurface-property-spray.md).
5. **Build primitives by retyping the fake port.** The writeup walks the fake port through
   successive `ip_kotype` values: e.g. as a clock port to brute-force KASLR, then a task
   port for narrow reads via `pid_for_task`, and finally toward a kernel task port.
6. **tfp0.** With a stable read and a controlled fake port, construct a kernel task port
   (`task_for_pid(0)`-equivalent) giving arbitrary kernel R/W — see
   [kernel-task-port](kernel-task-port.md).

??? example "Why the spray content matters"
    The reclaim object must (a) land in the same allocation size class as the freed
    `ipc_port` and (b) contain a byte layout that the kernel will accept as a minimally
    valid port. Fields such as the IPC context are used as a side channel to confirm which
    sprayed buffer landed on the dangling slot before any dangerous operation is performed.

## Detection

- **Telemetry on IOSurface user-client traffic:** a process issuing the async
  surface-notify path together with large Mach-port allocation bursts is anomalous for
  most apps.
- **Forced zone GC** (`mach_zone_force_gc`) from an unprivileged app is rare and a strong
  grooming signal when correlated with port spray.
- **Port-count anomalies:** a process holding thousands of ports followed by mass
  deallocation suggests reclaim grooming.
- **Panics / Jetsam logs** from malformed fake ports (teardown of a half-valid port) are a
  loud post-failure indicator on devices that log them.

## Mitigation

- **Patched in iOS 11.2 / tvOS 11.2 / watchOS 4.2** — the extra port reference drop in the
  IOSurface notify path was fixed; this is the primary mitigation.
- **`zone_require` / zone validation** (added in later XNU) checks that an object lives in
  the zone it claims to, breaking cross-zone reclaim of a port slot with an `OSString`.
- **Reference-count saturation / range checks** on IPC objects detect over-release before
  the free.
- **PAC and PPL** (later A-series / iOS) raise the cost of turning the fake-port R/W into
  durable kernel-task control. KASLR forces the leak step before any pointer is usable.

## References

- [Siguza — v0rtex writeup](https://blog.siguza.net/v0rtex/)
- [Siguza/v0rtex (source + README)](https://github.com/Siguza/v0rtex)
- [Project Zero — A survey of recent iOS kernel exploits](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [NVD — CVE-2017-13861](https://nvd.nist.gov/vuln/detail/CVE-2017-13861)
