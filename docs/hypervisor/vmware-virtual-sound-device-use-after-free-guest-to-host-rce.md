# VMware virtual sound device use-after-free guest-to-host RCE (CVE-2019-5527)

> A use-after-free in VMware's emulated virtual sound device lets a guest with non-administrative access drive a freed host object into reuse, yielding code execution in the host VMX process.

## Mechanism

!!! note "Bug class: use-after-free over a guest-controlled device object lifecycle"
    The virtual sound device shared across ESXi, Workstation, Fusion, VMRC and
    Horizon Client is emulated entirely in the **host** VMX userworld. The guest
    programs the device through MMIO/port registers and DMA buffers, and these
    register writes drive a state machine that allocates, references, and frees
    host-side objects (buffers, stream/DMA descriptors, callback contexts).

    The security boundary is crossed because the emulator's notion of an object's
    lifetime is **driven by guest input**. A guest can issue a sequence of
    operations that causes the host to free an object while a pointer to it is
    still retained (a dangling reference), then trigger a later operation that
    dereferences that stale pointer. Between the free and the stale use, the
    guest can cause the host allocator to hand the same chunk back out and seed
    it with attacker-influenced contents — converting an invalid dereference into
    a controlled read/write or a controlled indirect call.

    The invariant being violated is *exclusive ownership and validity of a host
    object for the duration of every reference to it*. Emulated devices that tie
    object teardown to a guest-issued reset/reconfigure, while another guest path
    still holds or re-enters with the old handle, repeatedly produce this class
    of UAF. It is the same root cause whether the freed object is a DMA buffer, a
    stream descriptor, or a function-pointer-bearing context.

## Walkthrough

!!! warning
    Historical and **patched** (VMSA-2019-0014, 2019). The following is a
    conceptual reconstruction from the public CVE/advisory. No offsets, struct
    layouts, allocator-grooming recipe, or exploit code are given.

1. The guest loads a driver for the emulated sound device and programs its
   control registers to allocate host-side stream/buffer state.
2. A guest-issued reconfigure, reset, or teardown causes the host emulator to
   **free** one of those objects while a reference to it survives elsewhere in
   the device state.
3. The guest grooms the host VMX heap so the freed chunk is reallocated and
   populated with attacker-chosen bytes (a fake object / overwritten vtable or
   length field).
4. A subsequent device operation follows the dangling reference, operating on
   the attacker-shaped reallocated memory — the use-after-free — to gain a
   read/write primitive or hijack control flow in the host process.

??? example "Conceptual lifecycle bug (illustrative only)"
    ```text
    guest: program device      -> host: obj = alloc(...)        // referenced
    guest: reset/reconfigure    -> host: free(obj)              // ref NOT cleared
    guest: heap-groom           -> host: alloc() reuses chunk    // attacker bytes
    guest: trigger device op    -> host: use(obj) on stale ptr   // UAF
    ```
    Only the free-with-retained-reference pattern is load-bearing; concrete
    fields and sizes are intentionally omitted.

## Detection

- **VMX crashes / core dumps**: `vmware-vmx` panics or segfaults in
  `vmware.log` (Backtrace/CoreDump/MonitorPanic) that correlate with guest
  sound-device activity are the primary host-side signal; failed exploitation
  typically faults on a poisoned/freed pointer.
- **ESXi vmkernel logs**: sporadic `vmx` userworld terminations or ZDUMPs for a
  specific VM, often clustered (the attacker grooms and retries).
- **Behavioral signal**: a guest performing rapid allocate/reset/reconfigure
  cycles on the audio device, or heavy audio-buffer churn from a context that
  has no legitimate audio workload, is anomalous.
- **EDR / host telemetry**: recurring per-VM `vmware-vmx` restarts and new core
  dump files appearing under the VM's directory.

## Mitigation

- **Patch** to the fixed builds from VMSA-2019-0014:
  - Workstation 15.x: **15.5.0**
  - Fusion 11.x: **11.5.0**
  - VMware Remote Console (VMRC): **10.0.5**
  - Horizon Client: **5.2.0**
  - ESXi 6.0 / 6.5 / 6.7: the corresponding 2019 ESXi patch builds.
- **Reduce attack surface**: remove the virtual sound device from VM
  configurations where audio is not required, so the vulnerable emulation path
  is never exposed to the guest.
- **OS/compiler defense**: the durable fix class is to null out all references on
  free, refcount shared device objects, and reset device state atomically;
  host-side heap hardening (quarantine/allocator randomization) raises the cost
  of grooming the freed chunk.

## References

- [NVD: CVE-2019-5527](https://nvd.nist.gov/vuln/detail/CVE-2019-5527)
- [VMSA-2019-0014 (Broadcom/VMware advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23559)
- [Rapid7: VMSA-2019-0014 / CVE-2019-5527](https://www.rapid7.com/db/vulnerabilities/vmsa-2019-0014-cve-2019-5527/)
