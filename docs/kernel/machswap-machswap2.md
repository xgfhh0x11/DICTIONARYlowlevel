# machswap / machswap2 (CVE-2019-6225)

> Ben Sparkes' iOS 11–12.1.2 kernel exploits that turn a MIG reference-counting bug in `task_swap_mach_voucher()` into a dangling voucher, then into a fake kernel task port (tfp0).

## Mechanism

!!! note "The invariant abused"
    Mach Interface Generator (MIG) stubs and the routines they call must
    keep object reference counts exactly balanced: an object passed in is
    released exactly as many times as it was retained. `task_swap_mach_voucher()`
    mishandled `ipc_voucher` reference counting, so the kernel could drop a
    reference it never owned — **over-releasing a voucher and freeing it while
    a pointer to it still lived** in the calling thread's `ith_voucher` field.

    That dangling `ipc_voucher` is the boundary break. From there machswap
    applies port-oriented technique (mach-port-oriented-programming.md):
    reclaim the freed voucher slot with attacker bytes, disclose an address,
    and progressively forge an object the kernel treats as the kernel task
    port. It is the same bug family as voucher-swap.md (Brandon Azad), with a
    different exploitation route; the strategy also draws on the earlier
    v0rtex.md voucher work.

## Walkthrough

!!! warning "Historical, patched (iOS 12.1.3) — study only"
    Conceptual flow from the public README/survey. Offsets and zone sizes
    are version-specific and omitted.

**1. Spray and free vouchers.** Allocate many `ipc_voucher` objects, then
trigger the over-release so one voucher is freed while the thread still
references it via `ith_voucher` — a classic
../primitive/use-after-free.md.

??? example "Shape of the primitive"
    ```text
    spray ipc_voucher objects
    call task_swap_mach_voucher -> extra release -> voucher freed
    free the remaining sprayed vouchers, force zone GC
    -> ith_voucher now dangles into a reusable slot
    ```

**2. Reclaim and disclose.** Reallocate the freed slot with controlled data,
then call `thread_get_mach_voucher()` so the kernel writes a pointer (the
voucher's port) back — bootstrapping an address leak and limited read.

**3. Build a fake port.** Point the fake voucher's port field at a region the
attacker fully controls — IOSurface property bytes on machswap, **pipe
buffers** on machswap2 — yielding a port whose contents are directly
editable.

**4. Forge tfp0.** Shape that controlled port into a fake task port and read
it up into a fake **kernel** task port, giving a general
../primitive/arbitrary-read-primitive.md and
../primitive/arbitrary-write-primitive.md over kernel memory.

!!! note "machswap vs machswap2"
    **machswap** targets non-SMAP devices (A9 and earlier): it can place the
    fake port in *user* memory because the kernel may dereference user pages.
    **machswap2** adds support for SMAP-class devices (A10/A11) by keeping the
    fake-port backing in *kernel* memory (pipe buffers), since SMAP forbids
    kernel access to user pages.

## Detection

- Userspace exercising `task_swap_mach_voucher` / voucher MIG routines at
  high volume, followed by voucher-zone garbage collection.
- Reclaim sprays sized to the voucher slot via IOSurface properties or pipe
  buffers immediately after voucher frees.
- A task/kernel-task port whose backing memory lies outside legitimate port
  zones (fake-port signature shared with mach-port-oriented-programming.md).

## Mitigation

!!! warning "Fixed by Apple"
    CVE-2019-6225 was patched in iOS 12.1.3 by correcting the voucher
    reference-count handling in the MIG path.

- Audit MIG stubs and callees for balanced retain/release (the root fix).
- Type-stable, isolated voucher/port zones frustrate reclaiming a freed slot
  with foreign data.
- SMAP/PAN and pointer authentication
  (../mitigation/arm-pointer-authentication.md) raise the bar for the
  user-backed-fake-port and pointer-forging steps on newer hardware.

## References

- *A survey of recent iOS kernel exploits* — Project Zero — <https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html>
- *voucher_swap: Exploiting MIG reference counting in iOS 12* — Project Zero — <https://projectzero.google/2019/01/voucherswap-exploiting-mig-reference.html>
- machswap README (PsychoTea) — <https://github.com/PsychoTea/machswap/blob/master/README.md>
- machswap2 (PsychoTea) — <https://github.com/PsychoTea/machswap2>
