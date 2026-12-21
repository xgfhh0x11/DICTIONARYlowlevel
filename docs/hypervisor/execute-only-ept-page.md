# Execute-only EPT page (hidden breakpoint)

> An EPT entry whose read and write bits are cleared while the execute bit stays set, so the page executes normally but every data read or write traps to the hypervisor — the basis for a breakpoint or detour that disassemblers and self-checks cannot see.

## Mechanism

!!! note
    On Intel SLAT (EPT), each guest-physical frame's access rights are owned by
    the host EPT entry, not by the guest. The relevant invariant is that EPT
    permission bits (Read, Write, eXecute) are checked *independently* of the
    guest's own page tables. An **execute-only** page sets X=1 while clearing R=0
    and W=0. The CPU then fetches and runs instructions from the frame, but any
    *data* access (a read or a write) to the same guest-physical address fails the
    EPT permission check and raises an **EPT violation** VM-exit. This splits the
    single notion of "accessing a page" into two distinct paths — execute vs.
    read/write — that the hypervisor can service differently.

This asymmetry is what makes the breakpoint *hidden*. The host can keep a
modified copy of the page (with a breakpoint byte or a detour jump) live for
execution, while transparently presenting the original, clean bytes to anything
that *reads* the page. A guest debugger, integrity scanner, or anti-cheat that
checksums its own `.text` reads the pristine copy and sees nothing; the CPU,
fetching instructions, runs the instrumented copy. The isolation-boundary angle:
the guest cannot inspect or alter EPT permissions, so it has no architectural way
to observe that reads and executes of the "same" address are being routed to
different host frames. It is a defensive/introspection primitive (stealth
breakpoints for analysis) that is equally the substrate for EPT-based rootkit
hooks. See [EPT split](ept-split.md) and
[EPT-based stealth hooking](ept-based-stealth-hooking.md).

## Walkthrough

HyperDbg implements two flavors. Both rely on the execute-only state.

**Permission states (one EPT entry, two phases):**

```
default        : R=1 W=1 X=1   -> normal frame
armed (X-only) : R=0 W=0 X=1   -> execution allowed, any read/write => EPT violation
```

**Classic stealth int3 hook (`!epthook`):**

1. Copy the target page (Page A) to a fresh host frame (Page B).
2. Write `0xCC` (int3) at the target instruction's *first byte* on Page B.
3. Point the EPT entry at Page B and set it execute-only (`R=0 W=0 X=1`).
4. On execution, the int3 fires and the Exception Bitmap forces a VM-exit; the
   hypervisor decides whether the `#BP` is its own (deliver to debugger) or
   foreign (re-inject into the guest).
5. On a *read or write* of that page, an EPT violation occurs. The handler swaps
   the entry back to the original Page A, sets `R=1 W=1 X=0`, and sets the
   Monitor Trap Flag (MTF). The data access then sees clean bytes.
6. MTF causes a single-step VM-exit; the handler reverses the entry to the
   execute-only Page B (`R=0 W=0 X=1`), re-arming the hidden breakpoint.

**Hidden detour (`!epthook2`):**

The handler instead clears R/W and sets X on the entry, copies Page A to Page B,
and patches Page B with an absolute jump to the hook function (lengths computed
with a length-disassembler engine so a whole instruction is overwritten).
Execution lands on the detour; reads of the page are trapped and served the
original bytes. `!epthook2` behaves like a hidden inline hook and is faster than
the classic variant, but `!epthook` works in both user- and kernel-mode without
restriction.

!!! warning
    The breakpoint/detour byte must sit on an instruction boundary. Patching a
    non-first byte changes decoding and corrupts execution. Also, two
    detour-style hooks cannot share one physical page in this design — the
    read/execute split is per-frame.

## Detection

- **Read/execute divergence:** a guest can copy its own code to a buffer and
  compare the bytes it *read* with bytes it *executes* (e.g. compute a checksum,
  then jump into the region) — a mismatch reveals a split mapping.
- **EPT-violation timing:** the trap-swap-MTF-swap cycle on every data touch of a
  hooked page is far slower than a normal access; tight read loops over `.text`
  show anomalous latency.
- **Host telemetry:** for defenders running the VMM, the authoritative signal is
  the EPT entry itself — frames left in an `R=0 W=0 X=1` state, paired shadow
  frames, and per-page EPT-violation counts.

## Mitigation

- Treat execute-only EPT entries and paired shadow frames as host-owned
  introspection state and audit/alert on them; the guest must never be able to
  read or modify EPT permissions.
- Where stealth hooking is hostile, hypervisor-level integrity monitoring can
  compare the executable view against the read view of every guest code frame.
- Minimize the window: re-arm (swap back to X-only) promptly after the MTF step
  so the clean page is exposed only for the single trapped access.

## References

- [Design of !epthook (hidden hook with EPT - stealth breakpoints) — HyperDbg docs](https://docs.hyperdbg.org/design/features/vmm-module/design-of-epthook)
- [Design of !epthook2 (hidden hook with EPT - detours) — HyperDbg docs](https://docs.hyperdbg.org/design/features/vmm-module/design-of-epthook2)
