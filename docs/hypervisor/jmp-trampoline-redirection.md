# JMP trampoline redirection (shadow-page detour)

> An inline-detour hook installed only on the *execute* (shadow) copy of a split EPT page: a `JMP` over the function prologue diverts control to a hypervisor-supplied handler that, after running, trampolines back into the original code — exit-free in steady state, and invisible to guest reads.

## Mechanism

!!! note
    Unlike an `int3` hyper-breakpoint (which costs a `#BP` VM-exit on every hit),
    a JMP trampoline patches an actual control-transfer instruction into the
    function prologue. With an [EPT split](ept-split.md) the patch lives **only in
    the execute-only shadow frame**, while the clean frame (served to reads) keeps
    the original bytes (see [shadow page mapping](shadow-page-mapping.md)). The CPU
    *fetches* the JMP and diverts; any in-guest *read* of the same address sees
    pristine code. Because the redirect is ordinary execution, there is no per-hit
    VM-exit once the split is set up — the cost is the EPT-violation handling that
    maintains the split, not the hook itself.

The detour relies on a stable far-enough reach: on x86-64 a relative `JMP rel32`
covers ±2 GB, so engines often use a 14-byte absolute indirect form to reach an
arbitrary 64-bit handler.

## Walkthrough

Construction (secret club introspection write-up; EPT-hook references):

1. **Split the page** containing the target function into 4 KB granularity and
   clone it into a shadow frame; remove execute from the clean frame so fetches
   trap and resolve to the shadow.
2. **Patch the shadow only.** Overwrite the prologue with a detour to the handler.
   For an arbitrary 64-bit target, a register-free absolute jump is used:

   ```asm
   ; 14-byte absolute indirect jump, no register clobber:
    jmp qword ptr [rip+0]    ; FF 25 00 00 00 00
   dq  handler_address       ; 8-byte absolute target follows inline
   ```

   Saved (overwritten) original bytes are preserved so they can be re-executed.
3. **Handler runs**, observing/altering guest state from the hypervisor's
   perspective.
4. **Trampoline back.** After the handler, control returns via a second JMP that
   executes the relocated original prologue bytes and then jumps to the
   instruction following the patch, resuming the genuine function. Per the secret
   club write-up this "avoids register clobbering and reduces VM-exits compared to
   breakpoint-based approaches, enabling seamless return to original function
   logic."

   !!! warning
       The relocated prologue must be *length-disassembled* so the JMP doesn't
       split an instruction, and any RIP-relative operands in the moved bytes must
       be fixed up. Patching a prologue shorter than the detour, or one that is a
       branch target mid-instruction, corrupts execution.

Expected observable: the executed prologue is a JMP to a handler, while a read of
the same bytes (when the split is correct) returns the original prologue; steady-state
hits incur no VM-exit.

## Detection

- This is a classic split-view hook, so the detectors in
  [hypervisor-assisted hook detection](hypervisor-assisted-hook-detection.md)
  apply: read/exec divergence (write-to-padding), RDTSC timing, and cross-core
  thread-race timing that exposes the EPT-violation overhead of maintaining the
  split.

## Mitigation

- For a defensive monitor, mirror guest writes into both frames and normalize
  timing to resist the above detectors (perfect stealth is not guaranteed).
- To prevent malicious detour-hooking, the trusted hypervisor must own EPT/altp2m
  configuration so a compromised guest component cannot install shadow detours; in
  nested setups L0 must faithfully shadow L1 splits.

## References

- secret club, "Hypervisors for Memory Introspection and Reverse Engineering" (shadow-page detours, 14-byte indirect JMP, split view) — <https://secret.club/2025/06/02/hypervisors-for-memory-introspection-and-reverse-engineering.html>
- Maurice Heumann (momo5502), "Detecting Hypervisor-assisted Hooking" (split-view hook model + detection) — <https://momo5502.com/posts/2022-05-02-detecting-hypervisor-assisted-hooking/>
