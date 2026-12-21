# QEMU eepro100 DMA-reentry stack overflow (CVE-2021-20255)

> A guest-to-host denial of service in QEMU's emulated Intel i8255x (eepro100) NIC where guest-programmed DMA re-enters the device's controller-command handler, recursing without bound until the host QEMU process exhausts its stack.

## Mechanism

!!! note
    The eepro100 model (`hw/net/eepro100.c`) processes a guest-driven *command
    block* (CB) list: it DMAs each command descriptor from guest memory, acts on
    it, and follows the link to the next. The implicit invariant is that DMA reads
    target ordinary guest RAM and that command processing makes forward progress.
    In CVE-2021-20255 a guest can program the controller so that a DMA performed
    while handling a command **re-enters the device's own command-processing path**
    (a DMA-reentrancy condition). Because nothing on this path bounds the depth or
    breaks the cycle, the handler calls back into itself for each re-entry,
    building an unbounded **recursion**. The host QEMU thread's call stack grows
    until it overflows, aborting the process. The corruption is in the *host*, so
    a low-privileged guest crosses the guest→host boundary as a denial of service
    (and burned host CPU before the crash).

This is a stack-exhaustion sibling of the QEMU DMA-reentrancy UAF/loop family —
compare the heap-UAF shape in
[qemu-e1000e-mmio-address-use-after-free](qemu-e1000e-mmio-address-use-after-free.md)
and the infinite-loop shape in
[qemu-e1000-tx-descriptor-infinite-loop](qemu-e1000-tx-descriptor-infinite-loop.md).

## Walkthrough

From the public, already-patched advisory (oss-security, Red Hat / SUSE Bugzilla,
upstream qemu-devel patch). Conceptual reproduction only.

1. The guest brings up the eepro100 and builds a command-block list in memory it
   controls.
2. It arranges a command whose DMA access (descriptor fetch / data move) resolves
   back into the device, so that handling one command **re-enters** the
   controller-command routine rather than touching plain RAM.
3. Each re-entry pushes another frame of the command-processing call chain without
   a depth bound or cycle break — **infinite recursion**.
4. The host QEMU thread's stack grows until it overflows; the process aborts
   (SIGSEGV on the guard page) — a clean host DoS.

!!! warning
    Historical, patched issue (affects QEMU through the 5.x era). This entry stays
    conceptual: it names the bug class and invariant, not a tuned recursion-depth
    primitive or any escape.

??? example "Reentrancy-guard concept (closes the class)"
    ```c
    /* a device I/O dispatch refuses to recurse into itself */
    if (dev->mem_reentrancy_guard.engaged_in_io) {
        return; /* drop / error the re-entrant access instead of recursing */
    }
    dev->mem_reentrancy_guard.engaged_in_io = true;
    /* ... process command ... */
    dev->mem_reentrancy_guard.engaged_in_io = false;
    ```

## Detection

- Host side: QEMU crash with a **stack-overflow** signature — a SIGSEGV whose
  backtrace shows deep, repeating eepro100 command-processing frames
  (`hw/net/eepro100.c`); AddressSanitizer "stack-overflow" reports.
- Resource telemetry: a guest driving one vCPU to sustained 100% in the eepro100
  path immediately before the QEMU process dies is a strong DoS signal.
- Behavioral: NIC command-block descriptors whose DMA targets resolve to device
  MMIO rather than RAM are anomalous for any legitimate driver.

## Mitigation

- Apply the upstream QEMU fix for CVE-2021-20255 and run a build with the device
  `mem_reentrancy_guard` reentrancy protection (distro backports: Debian, Ubuntu,
  Red Hat, SUSE).
- Prefer `virtio-net` over the legacy emulated eepro100 for untrusted guests.
- Defense-in-depth: confine QEMU (seccomp, SELinux/sVirt, unprivileged user) and
  enable automatic guest restart/quarantine policies so a host DoS is bounded.

## References

- oss-security — CVE-2021-20255 (eepro100 stack overflow via infinite recursion): https://www.openwall.com/lists/oss-security/2021/02/25/1
- Red Hat Bugzilla 1930646 — CVE-2021-20255: https://bugzilla.redhat.com/show_bug.cgi?id=1930646
- SUSE Bugzilla 1182651 — CVE-2021-20255: https://bugzilla.suse.com/show_bug.cgi?id=1182651
