# EPT-based stealth hooking

> Hiding an inline patch or breakpoint from the guest by serving *executed* bytes from a hooked host frame while every *read* of the same guest-physical address is transparently redirected to the clean, un-patched frame.

## Mechanism

!!! note
    EPT-based stealth hooking exploits the independence of the **Execute** bit from
    the **Read/Write** bits in an EPT leaf entry. The host keeps two host frames for
    one guest-physical page: a *clean* frame holding the original bytes and a *shadow*
    frame holding the patched bytes (an `int3`/`0xCC` breakpoint or an absolute-`JMP`
    detour). The EPT leaf for the target GPA is set **execute-only** (X=1, R=0, W=0)
    and pointed at the shadow frame. Instruction fetches therefore run the patched
    code, but any *read or write* of that GPA raises an
    [EPT violation](ept-violation-handling.md) (because R=0/W=0), letting the host
    swap in the clean frame for the data access.

The integrity property this defeats is **code-read/code-exec consistency**: software
and in-guest integrity checkers assume the bytes they read at an address are the
bytes that execute there. EPT stealth hooking breaks that assumption from *outside*
the guest. A self-checksum that reads the function sees the original bytes (clean
frame) and passes, while execution flows through the patched shadow frame — the hook
is invisible to in-guest memory reads. This is the workhorse primitive for stealth
breakpoints, API monitoring (DdiMon-style), and introspection, and equally for
EPT-hooking rootkits hiding inline patches. It builds directly on the
[EPT split](ept-split.md) and is typically scoped to a single
[altp2m view](altp2m-views.md).

## Walkthrough

Two public variants from HyperDbg illustrate the family:

**`!epthook` (stealth breakpoint).** Copy the target page to a shadow frame, write
an `int3` at the hook address in the shadow only, then:

1. Set the EPT leaf for the target GPA to **execute-only**, mapped to the shadow
   frame (X=1, R=0, W=0).
2. On a read/write of the page, an EPT violation fires. The handler restores the
   **clean** frame and flips permissions to **R=1/W=1, X=0**, letting the data access
   complete on original bytes.
3. The handler arms the **Monitor Trap Flag** so a VM exit fires after that single
   instruction retires; the handler then restores execute-only mapping the shadow
   frame.
4. When execution reaches the `int3`, the breakpoint is delivered via the
   exception bitmap as a VM exit — the hypervisor distinguishes its injected `int3`
   from a guest-legitimate one.

**`!epthook2` (inline detour).** Instead of a breakpoint, the shadow frame is patched
with an absolute `JMP` to a trampoline (built with a length-disassembler engine).
Because the redirect executes in VMX non-root mode without a VM exit at the hook
site, `!epthook2` is substantially faster than `!epthook`; reads/writes are still
caught by the same execute-only-then-swap-and-MTF cycle.

!!! warning
    Execute-only EPT pages are an Intel VT-x feature; AMD NPT lacks an execute-only
    encoding, so [NPT-based hooking](npt-based-hooking.md) must approximate it (e.g.
    trapping reads too), which is noisier and easier to time-detect. Without
    execute-only support a "stealth" hook leaks via every fetch faulting.

??? example "Permission/frame states across one read of a hooked page"
    ```
    steady state : EPT[gpa] = X=1 R=0 W=0  -> SHADOW frame (patched bytes execute)
    guest reads  : EPT violation (R=0)
       handler   : EPT[gpa] = X=0 R=1 W=1  -> CLEAN frame (original bytes), set MTF
    re-exec read : succeeds, returns original bytes
    MTF vmexit   : EPT[gpa] = X=1 R=0 W=0  -> SHADOW frame restored
    ```

## Detection

- **Self-checksum vs. behavior divergence:** a guest that hashes the bytes it *reads*
  at a function and compares against observed *runtime* behavior can detect the split,
  because reads see clean bytes while execution diverges.
- **Single-step vs. block execution:** single-stepping a hooked region forces
  per-instruction MTF/EPT-violation handling whose timing and trap pattern differ
  from native block execution.
- **Timing:** the extra EPT-violation + MTF round trip on every read of a hooked page
  inflates access latency measurably.
- **Host side:** EPT leaves with asymmetric R/W/X (notably execute-only) and frequent
  permission flips on code pages are the authoritative signal.

## Mitigation

- Restrict EPT/altp2m configuration to the trusted hypervisor control plane; never
  let guest state choose which frame backs execution.
- For defenders running such hooks legitimately, accept that perfect stealth is not
  achievable against a guest that can time and checksum its own code.
- To prevent a *malicious* host component from installing stealth hooks, audit EPT
  permission asymmetry and require that any execute-only / dual-frame mapping be
  recorded and attestable.
- Under nesting, L0 must faithfully shadow L1's execute-only semantics so an L2 guest
  cannot be silently hooked.

## References

- [Design of !epthook — HyperDbg Documentation](https://docs.hyperdbg.org/design/features/vmm-module/design-of-epthook)
- [Design of !epthook2 — HyperDbg Documentation](https://docs.hyperdbg.org/design/features/vmm-module/design-of-epthook2)
- [tandasat/DdiMon — Monitoring and controlling kernel API calls with stealth EPT hooks](https://github.com/tandasat/DdiMon)
- [wbenny/hvpp — lightweight Intel VT-x hypervisor (EPT stealth hook of ntdll!ZwClose)](https://github.com/wbenny/hvpp)
- [Hypervisors for Memory Introspection and Reverse Engineering — secret.club](https://secret.club/2025/06/02/hypervisors-for-memory-introspection-and-reverse-engineering.html)
