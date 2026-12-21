# QEMU USB EHCI resource consumption DoS

> A guest that builds a closed loop out of EHCI isochronous transfer descriptors (iTDs) makes QEMU's `ehci_process_itd` walk the list forever, pinning a host CPU at 100% and starving the host (CVE-2015-8558).

## Mechanism

!!! note "Isolation invariant: descriptor-list traversal must terminate"
    EHCI's periodic/async schedules are guest-built linked lists of transfer descriptors. The controller's state machine (`ehci_advance_state`) follows the guest-supplied "next" pointers, processing each iTD/siTD via `ehci_process_itd`. The implicit invariant is that the guest provides a **finite, terminating** list. Nothing forces that: the guest can program a descriptor whose next-pointer points back to an earlier descriptor, forming a **cycle**.

    On the vulnerable code, if the controller processes descriptors that perform no actual isochronous transfer, the loop never makes forward progress and never exits — `ehci_advance_state` keeps advancing through the circular list. The work runs on the **host** QEMU vCPU/IO thread, so a guest with only in-VM privilege consumes host CPU indefinitely. This crosses the isolation boundary as a resource-exhaustion DoS: the guest cannot read host memory, but it commandeers host scheduling.

## Walkthrough

Based on Red Hat Bugzilla 1277983 and the upstream fix (commit `156a2e4dbffa85997636a7a39ef12da6f1b40254`).

1. Guest has an EHCI controller (`-device usb-ehci`) and programs the periodic frame list / async schedule.

2. Guest constructs an iTD whose link pointer references a previous iTD, creating a closed loop, and arranges the descriptors so that no active transaction is actually performed.

3. The controller enters `ehci_advance_state` → `ehci_process_itd` and follows the cycle. With no active transfer to consume and no termination, processing repeats endlessly.

    ??? example "Conceptual shape of the fix (return error when no transfer happened)"
        ```c
        /* hw/usb/hcd-ehci.c — direction of the upstream fix */
        static int ehci_process_itd(EHCIState *ehci, EHCIitd *itd, uint32_t addr)
        {
            int xfers = 0;
            /* ... for each active transaction: do the transfer; xfers++ ... */

            /* If we processed no active transaction, signal an error so the
               scheduler stops instead of looping on a descriptor cycle. */
            return xfers ? 0 : -1;
        }
        ```
        Returning `-1` when `xfers == 0` lets the caller break out of the schedule walk, so a guest-built iTD loop can no longer spin forever.

4. Observable result on the host: one QEMU thread pegs a CPU core at 100%; the guest and host become unresponsive (DoS), with no crash.

!!! warning "Historical / patched"
    Moderate-severity DoS (CPU/resource exhaustion, no memory disclosure or code execution), disclosed and fixed upstream. Lab/defensive use only.

## Detection

- **Host CPU signature:** a single QEMU IO/vCPU thread stuck at 100% with the guest idle is the primary indicator; a host profiler/perf sample showing time concentrated in `ehci_process_itd` / `ehci_advance_state` confirms it.
- **Liveness watchdogs:** management-plane health checks that flag a VM consuming a full host core without guest workload surface this DoS.
- **Fuzzing:** USB schedule fuzzing that mutates iTD/siTD link pointers into cycles reproduces this and related EHCI loop bugs (a sibling siTD variant was reported separately).
- **Related sibling bug:** the siTD processing path had an analogous infinite-loop report on oss-security; detection logic should cover both iTD and siTD walks.

## Mitigation

- **Patch:** update to QEMU including commit `156a2e4dbffa85997636a7a39ef12da6f1b40254` (shipped in 2.5.x / distro `qemu 1:2.5+dfsg-2` and later), which makes `ehci_process_itd` return an error when no transfer occurred so the scheduler stops walking a descriptor cycle.
- **Reduce surface:** omit the EHCI controller for guests that do not need USB; prefer the minimal controller model required.
- **Resource caps:** pin/limit QEMU vCPU and emulator threads (cgroups CPU quota, `cputune`) so a looping device model cannot starve the whole host.
- **Confinement:** run QEMU under seccomp and an unprivileged uid so a misbehaving guest is contained to its own slice.

## References

- [Red Hat Bugzilla 1277983 — CVE-2015-8558 infinite loop in ehci_advance_state](https://bugzilla.redhat.com/show_bug.cgi?id=1277983)
- [QEMU commit 156a2e4dbffa85997636a7a39ef12da6f1b40254 — ehci: make ehci_process_itd return an error](https://gitlab.com/qemu-project/qemu/-/commit/156a2e4dbffa85997636a7a39ef12da6f1b40254)
- [oss-security: related EHCI siTD infinite loop](https://www.openwall.com/lists/oss-security/2016/04/18/6)
