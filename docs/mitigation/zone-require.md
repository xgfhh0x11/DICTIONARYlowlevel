# zone_require

> An XNU check that a kernel pointer really belongs to the zone its type demands — turning type-confused "fake objects" into instant panics.

## Mechanism

!!! note "The invariant"
    XNU's `zalloc` allocator groups objects of a given type into dedicated
    **zones** (e.g., Mach ports live in the `ipc.ports` zone). `zone_require()`
    enforces the invariant that *a pointer being used as a type T was actually
    allocated from the zone that holds type-T objects.* The security boundary it
    defends is **type safety at use time**: an attacker who can get the kernel to
    treat attacker-controlled data (say, a `kalloc()` buffer or an `OSData`
    payload) as a privileged kernel object is forced to fail the membership
    check, because that data does not live in the required zone.

This directly attacks the most valuable exploitation primitive on XNU: the
**fake `ipc_port`**. Historically, an attacker would spray a controlled buffer
shaped like a Mach port and trick the kernel into operating on it, yielding fake
send rights and arbitrary kernel read/write. `zone_require()` inserts a guard at
the hot paths (for instance, when an `ipc_port` is locked) asserting the port's
backing allocation resides in `ipc.ports`.

It composes with the broader XNU memory-safety stack: **kheap segregation**
(`KHEAP_DEFAULT` vs `KHEAP_DATA_BUFFERS`), **zone sequestering** (virtual
addresses stay bound to their original zone even after free), and **kalloc_type**
(randomized, type-bucketed isolation). `zone_require` is the runtime assertion;
the others structurally prevent the cross-type reuse it would otherwise catch.

## Walkthrough

High-level, from public Apple/Project-Zero material:

1. The kernel reaches a sensitive operation on an object pointer — classically
   locking a Mach port.
2. Before trusting it, the code calls a membership check (conceptually
   `zone_require(ptr, ipc.ports)`; the modern equivalents include
   `kalloc_non_data_require()` / `kalloc_data_require()` validating the pointer
   lies in the expected submap).
3. The allocator derives the zone owning `ptr` from zone metadata and compares
   it to the expected zone.
4. **Mismatch → panic.** A fake port forged in a data buffer fails immediately
   instead of granting a forged capability.

```text
   ipc_port_lock(port):
       zone_require(port, ipc.ports)   # forged buffer => panic
       ...
```

!!! warning
    `zone_require` narrows but does not erase type confusion. Bypass research
    targets reclaiming a *genuine* same-zone object (a real freed `ipc_port`
    reused via UAF passes the check), or finding sensitive paths that lack the
    guard. This is why Apple paired it with sequestering and kalloc_type rather
    than relying on the runtime check alone.

## Detection

- **On-device:** `zone_require` violations surface as **kernel panics** with a
  zone-mismatch / `zone_require` reason string in the panic log — a high-fidelity
  indicator of an in-progress type-confusion exploit. Collect and triage panic
  logs from managed fleets (MDM crash reporting).
- **Anomaly:** repeated zone-require panics on a device, or panics correlated
  with a specific app/userclient, suggest active exploitation attempts rather
  than random instability.

## Mitigation

- This *is* a mitigation; for defenders it means **keep the platform current** —
  `zone_require`, kheap segregation, zone sequestering, and kalloc_type only
  protect on OS versions that ship them, so enforce timely iOS/macOS updates.
- Maintain panic-log collection so zone-require faults are visible to the SOC.
- For kernel/driver authors: route all attacker-influenced allocations through
  data heaps/zones (never mix control structures with controlled data), and add
  membership checks before trusting object pointers on sensitive paths.

## References

- [Towards the next generation of XNU memory safety: kalloc_type — Apple Security Research](https://security.apple.com/blog/towards-the-next-generation-of-xnu-memory-safety/)
- [Exploiting Intel Graphics Kernel Extensions on macOS — RET2 Systems Blog](https://blog.ret2.io/2022/06/29/pwn2own-2021-safari-sandbox-intel-graphics-exploit/)
