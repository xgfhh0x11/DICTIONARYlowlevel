# VMware EHCI USB info leak (CVE-2020-3964)

> An information leak in the VMware USB 2.0 (EHCI) controller emulation lets a guest read privileged data out of the hypervisor (VMX) process memory.

## Mechanism

!!! note "Bug class: uninitialized/out-of-bounds read returned to the guest"
    The VMware EHCI emulation moves data between guest physical memory and
    host-side staging buffers for USB transfers. An information-leak bug in this
    path arises when the emulator returns host memory to the guest that it
    should not — either an **uninitialized heap region** (stale bytes from a
    prior allocation) or bytes read **past the intended bounds** of a buffer,
    driven by guest-controlled transfer-descriptor (qTD) length/offset fields.

    The guest programs an IN transfer (host-to-guest direction) and arranges for
    the emulator to copy more bytes, or bytes from a region it never properly
    initialized, into the guest's receive buffer. The result is a one-directional
    **info-leak across the guest/host boundary**: no host code execution, but the
    guest can read privileged information from the hypervisor's address space.

    The invariant violated is: *only data the host explicitly produced for this
    transfer may be delivered to the guest.* Returning uninitialized or
    out-of-range host bytes leaks heap layout, pointers, or other secrets that
    are valuable for defeating ASLR and chaining with a write primitive
    (e.g. the sibling EHCI overflow CVEs).

## Walkthrough

High-level reconstruction from VMSA-2020-0015 / ZDI material. No offsets or
exploit code.

1. The guest enables the virtual EHCI controller and builds a USB transfer
   schedule (QH + qTD) in guest physical memory.
2. The guest crafts an IN qTD whose length/buffer fields cause the emulator to
   copy host bytes that were never initialized for this transfer (or that lie
   just outside the intended source region).
3. The guest rings the controller; the emulator completes the transfer and
   delivers the host bytes into the guest receive buffer.
4. The guest reads its own buffer back and recovers leaked hypervisor memory.

??? example "Conceptual leak shape (illustrative)"
    ```text
    qTD { PID = IN, total_bytes = N, buffer_ptr -> guest receive area }
    // emulator stages N bytes from a host buffer that is larger/uninitialized
    // -> stale or OOB host bytes land in the guest-visible buffer
    ```

!!! warning
    Info leaks are force multipliers. A defender should assume any reliable
    guest-readable hypervisor-memory leak is being collected to bypass ASLR and
    will be paired with a corruption primitive.

## Detection

- **Telemetry is weak by design**: a pure read leak usually does **not** crash
  `vmx`, so absence of core dumps does not mean safety. Hunt on behavior, not
  on crashes.
- **Behavioral signal**: a guest that programs the virtual EHCI controller with
  unusual IN transfer descriptors, or repeatedly issues short/odd-length reads
  to probe host memory, especially on a VM with no legitimate USB use.
- **ESXi vmkernel / vmware.log**: while crashes are unlikely, look for any
  EHCI-related warnings or assertion messages emitted by the USB device model.
- **EDR / host telemetry**: correlate heavy virtual-USB I/O from guests with
  later signs of a targeted host exploit attempt (the leak typically precedes a
  write-primitive attempt).

## Mitigation

- **Patch** to the fixed builds from VMSA-2020-0015:
  - ESXi 6.5: `ESXi650-202005401-SG`
  - ESXi 6.7: `ESXi670-202006401-SG`
  - ESXi 7.0: `ESXi_7.0.0-1.20.16321839`
  - Workstation 15.x: **15.5.2**
  - Fusion 11.x: **11.5.2**
- **Reduce attack surface**: remove unused virtual USB/EHCI controllers from VM
  configurations so the leak path is not reachable from the guest.
- **OS/compiler defense**: zero-initialize host staging buffers before use and
  clamp copy lengths to the producer's actual byte count; these eliminate the
  uninitialized/OOB read class at the source.

## References

- [VMSA-2020-0015 (VMware/Broadcom advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23581)
- [VMSA-2020-0015 (vmware.com mirror)](https://www.vmware.com/security/advisories/VMSA-2020-0015.1.html)
- [NVD: CVE-2020-3964](https://nvd.nist.gov/vuln/detail/CVE-2020-3964)
