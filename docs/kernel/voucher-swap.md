# voucher_swap (CVE-2019-6225)

> Brandon Azad's exploit of a MIG reference-counting flaw in XNU's `task_swap_mach_voucher()` that over-releases an `ipc_voucher`, yielding a dangling pointer reclaimed into a fake kernel task port on iOS 12 (including A12 with PAC).

## Mechanism

!!! note
    MIG (Mach Interface Generator) defines a strict ownership contract for service
    routines: on **success** the routine takes ownership of every resource passed in, and
    must explicitly produce any out resource it returns. `task_swap_mach_voucher()` was a
    placeholder that ignored this — it overwrote the in/out `old_voucher` without releasing
    the prior reference and handed back the borrowed `new_voucher` as if it owned it. The
    net effect is an attacker-controllable extra add/drop of a reference on an
    `ipc_voucher`. Driving it as an over-release frees the voucher while a dangling pointer
    survives — a [Mach port / IPC object use-after-free](mach-port-use-after-free.md).

## Walkthrough

High-level, from the Project Zero writeup. Conceptual stages only.

1. **Spray vouchers.** Allocate many `ipc_voucher` objects to fill the zone and place a
   target voucher predictably; store one in a thread's voucher slot so a dangling
   reference can survive ([heap grooming](../primitive/heap-grooming-feng-shui.md)).
2. **Over-release.** Call the buggy MIG routine to drop the target voucher's reference one
   too many, freeing it while the thread's slot still points at the freed object.
3. **Free neighbours + force GC.** Free the surrounding vouchers and force zone garbage
   collection so the page is recycled into a different zone.
4. **Reclaim with an OOL ports array.** Send a Mach message carrying an out-of-line ports
   array sized to land on the freed voucher slot — see
   [ool-ports-array-spray](ool-ports-array-spray.md). Aligning the array so a port pointer
   overlaps the voucher's reference-count field turns the same refcount bug into a
   controlled pointer increment.
5. **Pivot to a controllable port.** Materialize a voucher port for the freed object, abuse
   the overlap to obtain a send right to an `ipc_port` that overlaps a controlled buffer
   (e.g. a pipe buffer), giving read/write over a [fake port](fake-mach-port-fakeport.md)
   via file descriptors.
6. **Kernel R/W and tfp0.** Build a fake kernel task structure in the controlled buffer,
   bootstrap a narrow read (the `pid_for_task` trick), then a full
   [kernel task port](kernel-task-port.md) for arbitrary kernel memory access.

!!! warning
    On A12, arbitrary kernel R/W is **not** arbitrary code execution: ARMv8.3 Pointer
    Authentication signs kernel pointers. voucher_swap delivered the R/W primitive that
    enabled later analysis of forging A-key-signed pointers — see
    [pac-signing-gadget-bypass](pac-signing-gadget-bypass.md).

## Detection

- **Use of `task_swap_mach_voucher`** at all is a strong signal — it is not a routine
  legitimate apps call.
- **Voucher allocation bursts + mass free + forced zone GC** from one process indicate
  reclaim grooming.
- **OOL ports array messages** sized to a freed zone, correlated with voucher activity, are
  anomalous IPC traffic.
- **Kernel panics** from malformed reclaimed objects on failed attempts are a loud
  post-failure indicator.

## Mitigation

- **Patched in iOS 12.1.3 / macOS 10.14.3 / tvOS 12.1.2** — the MIG semantics of the
  voucher swap routine were corrected (primary mitigation).
- **MIG lifetime auditing / generated-wrapper hardening** prevents the broad class of
  reference miscounting that this and prior bugs exploited.
- **Reference-count range checks** (iOS 12 restricted valid refcounts, e.g. 1..0x0fffffff)
  reduce reliability of over-release/overflow plays, though they did not block this bug.
- **`zone_require`** breaks cross-zone reclaim of a voucher slot with an OOL ports array.
- **PAC / PPL** raise the cost of converting R/W into durable kernel-task control.

## References

- [Project Zero — voucher_swap: Exploiting MIG reference counting in iOS 12](https://projectzero.google/2019/01/voucherswap-exploiting-mig-reference.html)
- [Project Zero — A survey of recent iOS kernel exploits](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [NVD — CVE-2019-6225](https://nvd.nist.gov/vuln/detail/CVE-2019-6225)
