# VMI breakpoint injection (int3 trap to hypervisor)

> A virtual-machine-introspection technique that writes an `int3` (0xCC) byte into guest code so that when the guest reaches it, the resulting #BP traps out to the hypervisor (VMEXIT), letting an out-of-guest tool observe/control execution — the basis of DRAKVUF/LibVMI-style hidden breakpoints.

## Mechanism

!!! note
    A hypervisor can read and write guest memory from outside the guest. VMI
    breakpoint injection overwrites the first byte of a target instruction with
    `int3` (opcode 0xCC). When a guest vCPU executes it, the #BP exception is
    configured (via the exception bitmap) to cause a **VM-exit** to the
    hypervisor instead of being delivered to the guest. The introspection tool's
    handler runs out-of-guest, inspects/edits guest state to "bridge the semantic
    gap," then restores the original byte (or steps over it) and resumes. The
    invariant for *stealth*: the guest must not be able to observe the injected
    0xCC. A naive single shared view fails this — guest code that reads its own
    text sees the breakpoint. DRAKVUF solves it with **altp2m / EPT views**: a
    vCPU about to run the target process is switched to an EPT view whose page
    frames contain the breakpoints, while reads from other contexts use an
    unmodified view (execute/read split). **Abuse/defensive duality:** the same
    primitive powers malware analysis sandboxes and "evasive" out-of-guest tooling
    (see [VMI-based evasive monitoring](vmi-based-evasive-monitoring.md)).

Concrete EPT-backed realization is the [hyper-breakpoint](hyper-breakpoint.md);
the productized variant is
[DRAKVUF stealth int3 breakpoint injection](drakvuf-stealth-int3-breakpoint-injection.md).

## Walkthrough

Conceptual flow (from LibVMI/DRAKVUF and the Cyberus VMI breakpoint analysis):

1. Resolve the guest virtual address of interest (e.g. a syscall handler) and walk
   the guest page tables to its guest-physical/frame.
2. Save the original byte; write `0xCC` into a breakpoint-bearing copy of the page;
   point the relevant EPT/altp2m view at that copy.
3. Ensure #BP causes a VM-exit (exception bitmap bit for vector 3); when the guest
   hits it, the hypervisor handler fires.
4. In the handler: read guest registers/memory (bridge the semantic gap), log the
   event, then either single-step the original instruction with the original byte
   restored or emulate it, and switch the view back.

Expected: each hit produces a VM-exit observable to the out-of-guest tool; with
altp2m, in-guest reads of the page still see the original bytes.

!!! warning
    Conceptual; this is analysis/defensive tooling. It requires hypervisor-level
    access to the guest (you already own the VMM).

## Detection

- In-guest anti-analysis can probe for 0xCC in its own text, timing anomalies from
  VM-exits, or altp2m/EPT view inconsistencies (read vs. execute divergence).
- Defenders running the VMI tool monitor breakpoint-hit rates for evasion attempts.

## Mitigation

- For stealth (analysis use): back breakpoints with execute-only EPT views so guest
  reads never see 0xCC; minimize VM-exit timing side effects.
- For a guest trying to resist external breakpoints: there is no in-guest fix when
  the hypervisor is hostile — this is why the hypervisor is the trust boundary.

## References

- [Cyberus Technology: Measuring the Cost of Virtual Machine Introspection (int3/0xCC VMI breakpoints)](https://cyberus-technology.de/en/articles/vmi-breakpoint-performance/)
- [Xen Project: Improving the Stealthiness of Virtual Machine Introspection on Xen (altp2m)](https://xenproject.org/blog/improving-the-stealthiness-of-virtual-machine-introspection-on-xen/)
