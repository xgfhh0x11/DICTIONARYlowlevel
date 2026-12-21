# SROP + mprotect

> Forge a signal frame so a single `rt_sigreturn` loads the `mprotect` (or `mmap`) syscall number and all its arguments at once, flipping a memory region to RWX, then jump into shellcode placed there.

## Mechanism

!!! note "The invariant"
    `rt_sigreturn` restores the **entire** CPU context from a `sigcontext`/`ucontext` structure sitting at the current `rsp`. The kernel does not authenticate this frame — it trusts that the bytes were written by its own signal-delivery path. SROP abuses that trust: a forged frame lets one gadget set *every* general-purpose register (`rax`, `rdi`, `rsi`, `rdx`, ...) plus `rip` and `rsp` in a single step (see [`sigreturn-oriented-programming`](sigreturn-oriented-programming.md)).

    The **+mprotect** variant aims that primitive at NX. Instead of forging an `execve` frame, the attacker forges an `mprotect(addr, len, PROT_READ|PROT_WRITE|PROT_EXEC)` frame. Because the sigreturn frame sets `rax`, `rdi`, `rsi`, and `rdx` simultaneously, one trigger turns an attacker-controlled page into RWX. Control flow then transfers to shellcode previously written into that page — defeating the [no-execute/DEP](../mitigation/no-execute-data-execution-prevention.md) boundary without needing per-argument `pop` gadgets, which may be scarce in a small or static binary.

## Walkthrough

High-level reproduction, following public CTF writeups (e.g. TAMUctf, DarkCTF) and the pwntools `SigreturnFrame` API. The chain is two-staged:

1. **Trigger** — get `rax = 15` (`__NR_rt_sigreturn`) and reach a `syscall` instruction. A common path: a `read()` returning 15 bytes, or a `pop rax; ret` gadget loading 15.
2. **Restore** — the forged frame below the trigger reloads context for `mprotect`, with `rip` aimed back at a `syscall` gadget so the very next instruction *is* the `mprotect` call. `rsp` is set so execution continues into a chosen region.

```python
from pwn import *
context.arch = 'amd64'

frame = SigreturnFrame()
frame.rax = constants.SYS_mprotect    # 10
frame.rdi = page_base                 # page-aligned region to mark RWX
frame.rsi = 0x1000                    # length
frame.rdx = 7                         # PROT_READ|WRITE|EXEC
frame.rip = syscall_ret               # the mprotect call itself
frame.rsp = pivot_into_shellcode      # continue here afterward

payload  = b'A'*offset
payload += p64(pop_rax_15) + p64(syscall_ret)   # stage 1: rax=15, trigger sigreturn
payload += bytes(frame)                          # stage 2: forged mprotect context
```

??? example "Why mprotect rather than execve"
    `execve("/bin/sh")` needs a writable "/bin/sh" string at a known address and gives a shell directly. The `mprotect` variant is preferred when the attacker already has a large attacker-controlled buffer (e.g. a `bss`/stack region filled by an earlier `read`) and wants to run *arbitrary* shellcode rather than just spawn a shell — common when the target syscall set is filtered or when staging a larger payload.

After the `mprotect` syscall returns, the region is RWX; the chain re-enters (often by pivoting `rsp` or returning to a known entry) so the bytes already staged there execute as code.

## Detection

- `rt_sigreturn` (syscall 15) invoked from a return address that is **not** the kernel's signal trampoline is anomalous; trace it with `strace`/`auditd` syscall auditing or an eBPF probe.
- An `mprotect`/`mmap` call requesting `PROT_EXEC` on a writable region (W^X violation), especially on the stack or heap, immediately preceding a control transfer into that region — a strong EDR signal.
- A `sigcontext`-sized blob (~248 bytes) on the stack feeding a full register reload shows up as an unusual stack layout in memory forensics.

## Mitigation

- **seccomp-BPF** allow-lists that deny or constrain `rt_sigreturn`, `mprotect`, and `mmap` break the chain; `SECCOMP_RET_KILL` on `mprotect(PROT_EXEC)` is effective.
- Enforce **W^X** so no mapping is simultaneously writable and executable; SELinux `execmem`/`execmod` policy denies making writable memory executable.
- Generic anti-corruption defenses raise the bar for the initial stack control: [stack canaries](../mitigation/fortify-source.md), [ASLR](../mitigation/address-space-layout-randomization.md), and [NX](../mitigation/no-execute-data-execution-prevention.md).

## References

- [Bosman & Bos, *Framing Signals — A Return to Portable Shellcode* (IEEE S&P 2014, PDF)](https://www.cs.vu.nl/~herbertb/papers/srop_sp14.pdf)
- [man 2 sigreturn](https://man7.org/linux/man-pages/man2/sigreturn.2.html)
- [SigReturn-Oriented Programming (SROP) — Practical CTF (mprotect chain)](https://book.jorianwoltjer.com/binary-exploitation/return-oriented-programming-rop/sigreturn-oriented-programming-srop)
- [pwntools — SigreturnFrame (rop.srop)](https://docs.pwntools.com/en/stable/rop/srop.html)
