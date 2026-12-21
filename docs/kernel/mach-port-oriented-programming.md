# Mach Port-Oriented Programming (POP/PUSH)

> A code-reuse style on XNU where attacker-controlled (fake or dangling) `ipc_port` objects are chained to coax the kernel's own Mach IPC machinery into yielding read, write, and control primitives.

## Mechanism

!!! note "The invariant abused"
    XNU's IPC subsystem trusts that a pointer held in a port-bearing
    structure (an `ipc_port`, an out-of-line ports array, a voucher's port
    field) actually refers to a real, kernel-allocated port. The Mach
    message machinery dereferences these pointers to walk port rights,
    deliver notifications, and translate names. **The security boundary
    breaks when an attacker can make one of those pointers reference memory
    they control.**

    Once a *fake* or *dangling* `ipc_port` is reachable from the IPC layer,
    the kernel itself performs the dangerous work: it reads fields out of the
    forged port and acts on them. Port-Oriented Programming (POP) is the
    discipline of *chaining* such controlled port objects — using one forged
    port to leak an address, that address to forge a second more capable
    port, and so on — until the attacker holds a port that behaves like the
    kernel task port. No kernel control flow is hijacked; the primitives are
    built entirely out of legitimate Mach operations applied to illegitimate
    objects. This makes POP a *data-only* technique against IPC.

The building blocks are a memory bug (see
../primitive/use-after-free.md or a heap overflow) plus
slab-grooming.md to place attacker data where a port pointer will
land.

## Walkthrough

!!! warning "Authorized research only"
    The steps below are the public, conceptual shape of POP as described in
    the cited NDSS 2021 paper and Project Zero survey. Exact zone names,
    field layouts, and offsets vary by XNU version and are intentionally
    omitted.

**1. Obtain a controllable port pointer.** A UAF on the `ipc.ports` zone, or
a heap overflow over an out-of-line ports array, leaves a port pointer aimed
at memory whose contents the attacker can influence.

??? example "Spraying a backing object under the dangling pointer"
    ```c
    // Conceptually: free a port, then reallocate its slot with
    // attacker-shaped bytes (e.g. via IOSurface properties, pipe buffers,
    // or OOL descriptors). The freed ipc_port slot now holds a fake port.
    groom_zone(IPC_PORTS_ZONE);
    trigger_uaf_on_port(victim);
    spray_fake_port_bytes();   // reclaim the slot with controlled data
    ```

**2. Disclose a kernel address.** Apply a benign Mach call to the fake port
that causes the kernel to copy a pointer back to userspace (for example,
requesting a notification so the kernel writes into a port-owned array, then
reading it back). This bootstraps a limited *read*.

**3. Chain ports to escalate.** Use the leaked address to craft a second
fake port that points its message/right fields at a target structure,
turning the limited leak into a general
../primitive/arbitrary-read-primitive.md and then an
../primitive/arbitrary-write-primitive.md.

**4. Forge a task-port equivalent.** Assemble a port that the kernel treats
as the kernel task port, giving full `mach_vm_read`/`write` over kernel
memory — the classic tfp0 outcome.

## Detection

- Anomalous churn in the `ipc.ports` / voucher zones: bursts of port
  allocation and free immediately followed by reclaim-sized sprays
  (IOSurface, pipes, OOL descriptors).
- Userspace issuing many `mach_port_request_notification`,
  `mach_port_insert_right`, or voucher calls against freshly created ports.
- On telemetry-rich builds: a port whose backing address falls outside known
  port zones, or whose generation/type fields are inconsistent — the exact
  signal the proposed **PUSH** defense validates.

## Mitigation

!!! warning "Memory safety is the real fix"
    POP is a *consequence* of a memory-corruption primitive. Eliminating the
    underlying UAF/overflow removes the technique entirely.

- **Zone isolation / type-segregated allocation** (see
  cross-cache-attack.md context): keeping `ipc_port` objects in dedicated,
  type-stable zones makes reclaiming a freed port slot with foreign data far
  harder.
- **Pointer/structure validation (PUSH):** the cited paper proposes
  checking that a port pointer lies in a legitimate port zone and that its
  fields are self-consistent before the IPC layer acts on it.
- **PAC on data pointers** raises the bar for forging the pointers a fake
  port relies on (see pac-signing-gadget-bypass.md for limits).

## References

- *POP and PUSH: Demystifying and Defending against (Mach) Port-Oriented Programming* (NDSS 2021) — <https://www.ndss-symposium.org/wp-content/uploads/ndss2021_5B-2_23126_paper.pdf>
- *A survey of recent iOS kernel exploits* — Project Zero — <https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html>
