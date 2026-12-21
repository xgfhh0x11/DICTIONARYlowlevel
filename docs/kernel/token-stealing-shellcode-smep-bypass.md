# Token-stealing shellcode + SMEP bypass (x64)

> The classic Windows x64 kernel post-exploitation pair: a ROP stub that clears the SMEP bit in CR4 so a user-mode payload can run in ring 0, and a token-stealing payload that copies the SYSTEM process token over the current process's token.

## Mechanism

!!! note
    Two boundaries are crossed here, conceptually independent. **SMEP** (Supervisor Mode
    Execution Prevention) forbids the CPU from *executing* user-mode pages while in ring 0;
    it is governed by **bit 20 of CR4**. If an exploit's plan is "redirect a kernel control-
    flow hijack to a user-mode shellcode buffer," SMEP blocks the fetch with a fault. The
    bypass is to first run a tiny **ROP chain built from kernel `.text` gadgets** that loads a
    CR4 value with bit 20 cleared and writes it back (`mov cr4, rcx`), after which the user
    payload executes. The **token-stealing payload** then crosses the *privilege* boundary:
    every process's `EPROCESS` holds a `Token` (an `_EX_FAST_REF`); copying the SYSTEM
    process's token into the current process makes it SYSTEM. Neither step is a memory-safety
    bug — they are the *finisher* that monetizes a separate control-flow or write primitive.

## Walkthrough

Conceptual reconstruction from Connor McGarr's "Panic! At The Kernel" (Windows 10 x64).
Offsets are version-specific and are shown only as named fields, not as a turnkey chain.

**SMEP-disable ROP (shape):**

```
pop rcx ; ret            ; rcx = CR4 value with bit 20 (SMEP) cleared
mov cr4, rcx ; ret       ; commit -> SMEP off
<user-mode shellcode>    ; now fetchable from ring 0
```

The CR4 value is the live value with bit 20 masked off (e.g. `...1506f8` -> `...506f8`); the
gadgets must come from kernel-resident code. See [disable SMEP via CR4
ROP](../mitigation/disable-smep-via-cr4-rop.md) and the related [page table entry overwrite for SMEP/NX
bypass](page-table-entry-overwrite-for-smep-nx-bypass.md) when a data-only route is
preferred.

**Token-stealing payload (logical steps):**

1. Get the current thread: read `gs:[0x188]` -> `_KTHREAD`.
2. Follow to `_EPROCESS` of the current process.
3. Walk `ActiveProcessLinks` (a doubly linked list) comparing `UniqueProcessId` until it
   equals **4** (the SYSTEM process).
4. Read SYSTEM's `Token`, mask the low `_EX_FAST_REF` reference-count bits (`& ~0xF`).
5. Write that token into the current process's `Token` field; return cleanly to user mode.

```
; conceptual, named fields only
mov  rax, gs:[0x188]        ; _KTHREAD
mov  rax, [rax + KTHREAD.Process]    ; _EPROCESS (current)
; ... walk EPROCESS.ActiveProcessLinks until UniqueProcessId == 4 ...
mov  rcx, [system + EPROCESS.Token]
and  rcx, 0xfffffffffffffff0
mov  [current + EPROCESS.Token], rcx
```

??? example "Why offsets are deliberately abstracted here"
    `KTHREAD.Process`, `EPROCESS.UniqueProcessId`, `ActiveProcessLinks`, and `EPROCESS.Token`
    offsets change between Windows builds; consult the public writeup for a specific version.
    This entry keeps them as symbols. See [EPROCESS token stealing](eprocess-token-stealing.md)
    and [Win10 2004 EPROCESS offset changes](win10-2004-eprocess-offset-changes-for-token-payloads.md).

The control-flow needed to reach either stub is supplied by a separate bug, often via a
[kernel ROP stack pivot](../primitive/kernel-rop-stack-pivot.md).

## Detection

- **Behavioral:** a non-SYSTEM process whose token suddenly equals the SYSTEM token (token
  duplication without a legitimate `DuplicateTokenEx`/impersonation call) — detectable via
  ETW/EDR token-context auditing and integrity-level jumps.
- **Crash/telemetry:** unexpected writes to `CR4`, or ring-0 execution faults followed by
  recovery, are abnormal; HVCI/PatchGuard violations may bugcheck.
- **Memory forensics:** `EPROCESS.Token` of a process not matching its parent's privilege
  lineage; an `ActiveProcessLinks` traversal pattern in captured shellcode.

## Mitigation

- **HVCI / VBS:** Hypervisor-enforced code integrity prevents executing unsigned/user pages in
  the kernel, defeating the "jump to user shellcode" model regardless of SMEP state.
- **kCFG / kCET:** Kernel Control Flow Guard and hardware shadow stacks constrain indirect
  calls/returns, breaking the ROP that flips CR4. See
  [supervisor-mode execution prevention](../mitigation/supervisor-mode-execution-prevention.md).
- **PatchGuard / KDP:** Kernel Data Protection and PatchGuard detect tampering with critical
  structures; CR4 manipulation and token swaps become more fragile and observable.
- **Keep the root bug patched** — the finisher is only reachable through a separate
  vulnerability.

## References

- [Panic! At The Kernel - Token Stealing Payloads Revisited and SMEP Bypass (Connor McGarr)](https://connormcgarr.github.io/x64-Kernel-Shellcode-Revisited-and-SMEP-Bypass/)
- [PINKPANTHER - Windows x64 token-stealing kernel shellcode (GitHub)](https://github.com/winterknife/PINKPANTHER)
