# Syscall hooking via EPT (LSTAR/SSDT trap)

> A hypervisor-level technique that intercepts guest system calls by trapping the SYSCALL entry (LSTAR) or SSDT dispatch through EPT permission tricks and execute-only shadow pages, so the hook is invisible to in-guest reads.

## Mechanism

!!! note
    Under VT-x, the second-level (EPT) translation has independent R/W/X permission
    bits per guest physical page. The invariant this technique exploits: a guest can
    read its own kernel pages, but the *EPT* can present **different** bytes for a
    read access than for an execute access of the same guest-physical page. A syscall
    hook is anchored at the SYSCALL entry — the **LSTAR MSR (0xC0000082)** points at
    `KiSystemCall64` on Windows — or at SSDT entries. The hypervisor installs a
    **shadow** copy of the target page containing the hook (an absolute jump or a
    `0xCC`), maps the EPT entry **execute-only** to the shadow, and keeps the original
    page for reads. Execution runs the hook; any read/write triggers an **EPT
    violation** VM-exit where the hypervisor swaps the *original* page back (then
    single-steps via the Monitor Trap Flag and re-arms), so in-guest integrity scans
    and PatchGuard see pristine bytes — out-of-guest interception that defeats
    guest-visible tamper checks.

## Walkthrough

Public reference: Rayanfam "Hypervisor From Scratch — Part 8". Conceptual setup:

1. **Anchor the hook.** Either hook the SYSCALL entry via `LSTAR` (0xC0000082) — noting
   that post-Meltdown it points to `KiSystemCall64Shadow` (KPTI/CR3 churn), which is
   why SSDT hooking is often preferred — or locate the SSDT
   (`KeServiceDescriptorTable[Shadow]`) and resolve a service:
   `target = (SSDT->pServiceTable[ApiNumber] >> 4) + SSDTbase`.
2. **Build the shadow page.** Copy the target page; in the copy patch an absolute jump
   to the hook (or a single `0xCC`).
3. **Split EPT permissions.** Point the EPT entry's page frame at the shadow and set it
   **execute-only** (read/write cleared). Now execute runs the shadow; reads/writes
   fault.
4. **Handle EPT violations.** On a read/write violation, restore the original page (or
   original permissions), set MTF, single-step the one instruction, then re-apply
   execute-only on the next exit. For the `0xCC` variant, the `#BP` is caught via the
   exception bitmap and the hypervisor swaps the original page back.
5. **Hide LSTAR.** Intercept RDMSR of `LSTAR` via the MSR bitmap and return the
   legitimate `KiSystemCall64` address (a "fake MSR") so the hook is invisible.

!!! warning
    Dual-use: this underlies legitimate VMI/EDR and debuggers (HyperDbg, DdiMon) and
    stealth rootkits alike. Documented for the technique, conceptually.

## Detection

- Timing: an execute-only/shadow split adds EPT-violation exits on reads of the hooked
  page; cross-core timing of reads vs executes can reveal it (see
  [VM-exit latency fingerprinting](vm-exit-latency-fingerprinting.md)).
- Introspection: compare the byte presented on read vs the byte actually executed
  (out-of-band physical read) to spot read/execute divergence; check for unexpected
  execute-only EPT entries over kernel text or SSDT pages.

## Mitigation

- Defenders: use a trusted hypervisor / measured boot so a malicious hypervisor cannot
  be inserted beneath the OS (see
  [Thin hypervisor injection](thin-hypervisor-injection.md)); HVCI/VBS enforce
  W^X on guest kernel pages.
- For benign use, prefer guest-cooperative hooking where possible; for defense, audit
  EPT permission maps from a higher-privilege monitor.

## References

- Rayanfam Blog, "Hypervisor From Scratch – Part 8: How To Do Magic With Hypervisor!": https://rayanfam.com/topics/hypervisor-from-scratch-part-8/
