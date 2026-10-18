# Intel CET Supervisor Shadow Stack

> The supervisor (ring-0) side of CET shadow stacks: per-privilege-level shadow-stack pointers in MSRs and a protected return-address copy that turns a kernel ROP attempt into a control-protection (#CP) fault, gated by `CR4.CET`.

## Mechanism

!!! note "Why it works"
    A shadow stack defeats ROP by keeping a **second, hardware-protected copy** of
    every return address: on `CALL` the CPU pushes the return address to both the
    normal stack and the shadow stack, and on `RET` it compares them — *if the two
    differ, the processor raises a control-protection (#CP) fault.* The *supervisor*
    variant extends this invariant into ring 0.

    - Supervisor shadow stacks are configured through the **`IA32_S_CET`** MSR
      (address `0x6A2`), the ring-0 counterpart of the user-mode `IA32_U_CET`
      (`0x6A0`). The low bits (`SH_STK_EN`, `WR_SHSTK_EN`) enable shadow-stack
      enforcement and the `WRSS` instruction for supervisor mode.
    - Because ring 0 has several privilege levels and the SSP must be switched on
      ring transitions, the architecture provides **per-privilege shadow-stack
      pointer MSRs**: `IA32_PL0_SSP`, `IA32_PL1_SSP`, `IA32_PL2_SSP`, and
      `IA32_PL3_SSP`. On a transition that raises CPL to 0, the processor loads SSP
      from `IA32_PL0_SSP`.
    - Master enablement is the **`CR4.CET` bit (bit 23)**. With `CR4.CET=0` no CET
      enforcement happens at all; the OS sets it before programming the `*_CET`
      MSRs. Shadow-stack pages carry a special "shadow stack" memory type — ordinary
      `MOV` stores fault, only call/return machinery and `WRSS`/`INCSSP`/`RSTORSSP`
      touch them.
    - Supervisor shadow stacks use a **busy bit** in a supervisor token at the stack
      base: `SETSSBSY` marks a shadow stack active (sets busy), `CLRSSBSY` releases
      it, and `RSTORSSP` switches to a shadow stack via a restore token. This
      prevents two logical processors from sharing one shadow stack.

    Invariant: *the return target read by `RET` lives in memory the attacker cannot
    forge — even in ring 0.* A kernel stack overflow that rewrites a saved return
    address leaves the shadow copy intact, so the mismatch faults instead of
    redirecting control.

## Walkthrough

**1. Confirm the architectural building blocks.** CET support is advertised by
`CR4.CET` (bit 23 / mask `0x800000`); software checks it before enabling:

```text
; pseudo-check used by an OS / hypervisor
mov  rax, cr4
test rax, 0x800000        ; CR4.CET — is CET enabled?
jz   cet_not_enabled
```

**2. The supervisor SSP lives in MSRs, not a GPR.** Software reads the live SSP
with `RDSSPQ` and programs the per-PL pointers via the MSRs:

```text
IA32_S_CET   = 0x6A2   ; supervisor CET config (SH_STK_EN, WR_SHSTK_EN, ENDBR_EN ...)
IA32_PL0_SSP = 0x6A4   ; SSP loaded on transition to CPL 0
IA32_PL1_SSP = 0x6A5
IA32_PL2_SSP = 0x6A6
IA32_PL3_SSP = 0x6A7
```

**3. Establish and switch supervisor shadow stacks** with the constrained
instructions (no plain `MOV` can write SSP):

```text
SETSSBSY      ; set busy bit in supervisor shadow-stack token -> activate
RSTORSSP mem  ; switch to another shadow stack via its restore token
CLRSSBSY mem  ; clear busy bit -> release the shadow stack
```

**4. Observe the fault on a kernel ROP attempt.** Overwrite a saved return address
on the normal kernel stack; on `RET` the shadow copy still holds the real caller,
the two disagree, and the CPU delivers a control-protection (#CP) fault instead of
jumping to the gadget.

!!! warning "Linux supports kernel *IBT*, not kernel shadow stack"
    The Linux 64-bit kernel implements only **userspace** shadow stack plus
    **kernel IBT**: per the kernel docs, *"Today in the 64-bit kernel, only
    userspace shadow stack and kernel IBT are supported."* Supervisor *shadow
    stacks* are most prominent in other OSes — e.g. Windows kernel-mode shadow
    stacks, where `IA32_PL0_SSP` holds the ring-0 shadow stack and supervisor
    tokens guard switching.

## Mitigation

(*Residual risk / what still gets through.*) Supervisor shadow stack protects
**backward edges** (kernel returns) only. Forward-edge hijacks — corrupting an
indirect `CALL`/`JMP` target, JOP, or COOP-style data-only call-site reuse — are
unaffected and need [Indirect Branch Tracking](intel-cet-indirect-branch-tracking.md)
or finer CFI such as [FineIBT](fineibt.md). A platform that ships kernel IBT but no
kernel shadow stack leaves ring-0 returns unprotected.

## References

- The Linux Kernel. *Control-flow Enforcement Technology (CET) Shadow Stack.* —
  <https://docs.kernel.org/next/x86/shstk.html>
- Connor McGarr. *Exploit Development: Investigating Kernel Mode Shadow Stacks on
  Windows.* — <https://connormcgarr.github.io/km-shadow-stacks/>
- Wikipedia. *Indirect branch tracking.* —
  <https://en.wikipedia.org/wiki/Indirect_branch_tracking>
