# EPT-switch single-step (swap to original view, step, swap back)

> Servicing a read of a hooked page by switching the faulting vCPU to the original, un-hooked SLAT view, single-stepping exactly one instruction so the access sees clean bytes, then switching back to the hooked view — the canonical "hyper-breakpoint" restore cycle.

## Mechanism

!!! note
    A SLAT-based hook (an [EPT split](ept-split.md) or
    [stealth hook](ept-based-stealth-hooking.md)) keeps two memory views: a *hooked*
    view whose target page is execute-only over a patched/breakpointed frame, and an
    *original* view whose page is plain readable over the clean frame. When a read or
    write of the hooked page traps with an
    [EPT violation](ept-violation-handling.md), the host cannot simply let the access
    run against the hooked frame (it would expose the patch) nor permanently relax the
    permission (it would destroy the hook). **EPT switching** resolves this by moving
    the *faulting vCPU* to the original view, executing exactly one instruction under
    that view so the read observes clean bytes, then switching the vCPU back to the
    hooked view.

The invariant this preserves is **code-read/code-exec consistency from the host's
side**: reads always resolve against the clean view, fetches always resolve against
the hooked view, and the window in which clean bytes are reachable is bounded to a
single instruction. The view swap is per-vCPU (so other vCPUs keep executing the
hooked view), and the single-step bound is what guarantees the guest cannot leverage
the temporary clean mapping for more than the one access it faulted on. This is the
mechanism DRAKVUF uses with Xen [altp2m](altp2m-views.md) views, and the restore path
behind HyperDbg's `!epthook`.

The single-step itself is realized with the **Monitor Trap Flag (MTF)**: after the
view swap the handler arms MTF and resumes; MTF causes a VM exit after the one
re-executed instruction retires, and *that* exit is where the host swaps back to the
hooked view. A "fast single-stepping" (FSS) optimization reduces the per-step cost by
caching emulation/step state across repeated steps on the same instruction.

## Walkthrough

DRAKVUF-style SLAT view-switch cycle for a read of a breakpointed page:

1. Steady state: vCPU runs the **hooked** altp2m view; target GPA is execute-only
   over the patched frame.
2. Guest reads the page → EPT violation (R=0). Handler identifies the GPA via
   `GUEST_PHYSICAL_ADDRESS`.
3. Handler switches *this vCPU* to the **original** view (clean, readable frame) and
   arms the **MTF**.
4. Resume: the faulting read re-executes against the clean view and returns original
   bytes. The instruction retires.
5. **MTF VM exit** fires. Handler switches the vCPU back to the **hooked** view and
   disarms MTF.
6. Execution continues; the next *fetch* of the page again runs the patched/`int3`
   frame.

```text
view = HOOKED (exec-only, patched)      ; steady
read -> EPT violation
  switch vCPU -> ORIGINAL (clean, R=1); set MTF; resume
re-exec read sees clean bytes; retires
  MTF vmexit: switch vCPU -> HOOKED; clear MTF
```

This is one of three classic **hyper-breakpoint** restore strategies; the public
comparison (Engineering / MDPI 2025) measures all three on 20 Intel Core
generations:

- **EPT switching** (this technique), with and without fast single-stepping.
- **Instruction repair** — write the original byte back, single-step, re-insert the
  breakpoint. Measured slowest of the three.
- **Instruction emulation** — emulate the one faulting instruction in the VMM without
  ever exposing clean bytes to the CPU. Measured fastest across all 20 platforms
  (median breakpoint-processing times as low as ~15 µs on modern parts such as the
  i7-12700H / i9-13900HX). The ordering (repair slowest, then EPT switching, then
  emulation) was consistent on every platform tested.

!!! warning
    The clean view is reachable for one instruction on the faulting vCPU. If the
    single-step bound is wrong (e.g. MTF not armed, or a fault/interrupt is delivered
    mid-step), the guest can either observe clean bytes for longer than intended or
    end up executing the un-hooked code — both break the hook's stealth or function.
    Concurrent vCPUs must not share the swapped view.

## Detection

- **Timing:** every read of a hooked page incurs an EPT violation, a view switch, an
  MTF single-step, and a switch back — a large, measurable latency spike a guest can
  time to map monitored pages.
- **Single-step artifacts:** MTF-driven single-stepping perturbs instruction timing
  and can interact visibly with performance counters or `rdtsc` deltas.
- **Behavioral divergence:** as with any EPT split, a guest that checksums the bytes
  it reads versus the behavior it executes detects the inconsistency.

## Mitigation

- Keep altp2m/EPT view configuration and view-switch control strictly host-owned;
  guests must not be able to pin or query which view a vCPU is on.
- Prefer instruction **emulation** where fidelity allows — it never exposes clean
  bytes to the guest CPU and (per the public comparison) is also the fastest, closing
  both a stealth gap and a performance gap relative to view-switching.
- Ensure interrupts/exceptions cannot be delivered inside the single-step window in a
  way that leaks the original view; bound the swap tightly to one instruction.
- Under nesting, L0 must shadow L1's view-switch + MTF semantics faithfully so an L2
  guest cannot detect or escape the restore cycle.

## References

- [EPT Switching vs. Instruction Repair vs. Instruction Emulation: A Performance Comparison of Hyper-Breakpoint Variants — Engineering (MDPI), 2025](https://www.mdpi.com/2673-4117/6/10/278)
- [Design of !epthook — HyperDbg Documentation](https://docs.hyperdbg.org/design/features/vmm-module/design-of-epthook)
- [Design of !epthook2 — HyperDbg Documentation](https://docs.hyperdbg.org/design/features/vmm-module/design-of-epthook2)
