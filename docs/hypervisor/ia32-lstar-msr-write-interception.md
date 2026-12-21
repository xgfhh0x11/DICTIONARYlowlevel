# IA32_LSTAR MSR write interception (syscall MSR hook)

> Trapping guest writes to `IA32_LSTAR` (MSR `0xC0000082`) via the VMCS MSR bitmap so the hypervisor sees the syscall entry point being installed — used to anchor the kernel base and to monitor syscall dispatch from outside the guest.

## Mechanism

!!! note
    On x86-64, the `SYSCALL` instruction transfers control to the address held in
    `IA32_LSTAR` (`0xC0000082`); on Windows this is `KiSystemCall64`/the syscall
    dispatcher. A VMX hypervisor that enables the **"use MSR bitmaps"**
    primary processor-based VM-execution control, and sets the write-bit for
    `0xC0000082` in the MSR bitmap, forces a **WRMSR VM-exit (basic exit reason 32)**
    every time the guest writes that MSR. Because the value is supplied by the guest
    in `RDX:RAX` and the index in `RCX`, the host observes the syscall entry point at
    the exact moment the OS installs it — no guest cooperation and no in-guest hook
    required.

This is a VM-exit-based intercept, not an inline patch. The host can record the
value, pass it through unchanged (transparent observation), or substitute a
different entry (an MSR-level syscall hook). Windows writes `IA32_LSTAR` reliably
during early boot, making the exit a dependable anchor for locating `ntoskrnl.exe`.

## Walkthrough

VMCS setup and handler flow (Intel SDM Vol. 3C; Rayanfam "Hypervisor From Scratch
Part 8"; secret club introspection write-up):

1. **Enable MSR bitmaps.** Set the *use MSR bitmaps* bit in the primary
   processor-based controls and program the bitmap address in VMCS field
   `0x2004` (`VMCS_CTRL_MSR_BITMAP_ADDRESS`). The 4 KB bitmap has four 1024-byte
   regions: read-low / read-high / write-low / write-high.

   ```text
   IA32_LSTAR = 0xC0000082  -> "high" range (0xC0000000–0xC0001FFF)
   index within high range  = 0xC0000082 - 0xC0000000 = 0x82
   set bit 0x82 in the WRITE-HIGH region -> WRMSR to LSTAR causes a VM-exit
   ```

   !!! warning
       Clearing the bit means *no* exit for that MSR — the guest accesses it
       natively. Set only the bits you intend to trap; trapping all MSRs is far
       noisier and slower.

2. **Handle exit reason 32 (WRMSR).** In the dispatcher, read `RCX` for the index
   and reconstruct the 64-bit value from `RDX:RAX`:

   ```c
   case EXIT_REASON_MSR_WRITE: { // 32
       uint32_t msr = guest_rcx();
       uint64_t val = ((uint64_t)guest_rdx() << 32) | (uint32_t)guest_rax();
       if (msr == 0xC0000082) {
           lstar_value = val;            // syscall entry just installed
           record_kernel_anchor(val);    // e.g. scan back for 'MZ'
       }
       __writemsr(msr, val);             // perform the write on the guest's behalf
       advance_guest_rip();              // skip the WRMSR
   }
   ```

3. **Resolve the kernel base.** Per the secret club write-up, scan memory backward
   from the `IA32_LSTAR` value to find the `MZ` PE header, yielding the virtual and
   physical base of `ntoskrnl.exe`. The intercept can then be removed (clear the
   bitmap bit) so steady-state syscalls run natively.

Expected observable: exactly one (or a few, per-CPU) WRMSR exits to `0xC0000082`
during early boot carrying the dispatcher address; thereafter, if unhooked, no
further exits for that MSR.

## Detection

- A guest can `RDMSR IA32_LSTAR` and compare against the value it wrote; if the host
  silently substituted a different entry, the read diverges (unless the host also
  traps RDMSR — exit reason 31 — and spoofs the return).
- Timing: if every syscall-MSR write incurs an exit, boot-time writes are slightly
  slower, but this is rarely measurable.

## Mitigation

- For transparent introspection, always perform the real write and, if also
  trapping `RDMSR`, return the value the guest expects (PatchGuard on Windows will
  flag a mismatched `IA32_LSTAR`).
- To prevent malicious MSR-level redirection, the trusted hypervisor must own the
  MSR bitmap and audit substitutions; nested guests must have L1 bitmaps faithfully
  composed by L0.

## References

- Rayanfam, "Hypervisor From Scratch – Part 8" (MSR bitmaps, WRMSR/RDMSR exits) — <https://rayanfam.com/topics/hypervisor-from-scratch-part-8/>
- secret club, "Hypervisors for Memory Introspection and Reverse Engineering" (LSTAR-to-kernel-base) — <https://secret.club/2025/06/02/hypervisors-for-memory-introspection-and-reverse-engineering.html>
