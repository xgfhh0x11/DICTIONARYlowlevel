# KVA Shadow (Windows PTI)

> Windows' kernel/user page-table isolation: run user mode with privileged kernel memory unmapped so the Meltdown transient load has nothing to leak — the Windows analogue of Linux KPTI.

## Mechanism

!!! note "Why it works"
    Meltdown (CVE-2017-5754, "rogue data cache load" / variant 3) lets a user
    instruction transiently read a *mapped* kernel address: the load faults, but
    before the fault retires the speculative read has already changed cache state,
    leaking the byte through a
    Flush+Reload channel. The precondition is
    that kernel memory is *translatable* from user mode — historically it was
    mapped (supervisor-only) into every process for performance.

    **KVA Shadow** removes that precondition. Per Microsoft, "each process may now
    have up to two address spaces: the kernel address space and the user address
    space," each with its own page-directory hierarchy (its own CR3):

    - **Kernel address space** — maps complete user *and* kernel memory; used while
      executing in the kernel.
    - **User ("shadow") address space** — maps user memory plus "only a minimal
      subset of kernel mode transition code and data pages needed to switch into
      and out of the kernel address space." The bulk of kernel memory is **not
      present**.

    User-half PDEs are replicated into both spaces; the kernel half is *not*
    replicated into the shadow. With kernel secrets simply *unmapped* during user
    execution, the Meltdown transient load has no valid translation to speculate
    on. Invariant restored: *unmapped memory cannot be (speculatively) read.*

## Walkthrough

KVA Shadow is built into the kernel; you operate and observe it rather than call
an API. Only specific "safe" structures are shadowed into the user page tables —
the per-processor transition stacks (`KTRANSITION_STACK`s), GDT, IDT, TSS and the
per-processor descriptor area (`KPROCESSOR_DESCRIPTOR_AREA`), all kept in a
contiguous, nonpageable region.

**1. Check mitigation state with the official tooling.** Microsoft's
`SpeculationControl` PowerShell module reports KVA Shadow status:

```text
PS> Install-Module SpeculationControl
PS> Get-SpeculationControlSettings

Windows OS support for kernel VA shadow is present: True
Windows OS support for kernel VA shadow is enabled: True
Windows OS support for PCID performance optimization is enabled: True
```

**2. The CR3 swap on the user/kernel boundary.** On a trap, the entry path
reloads CR3 with the kernel page-directory pointer; on return it restores the
shadow CR3. A per-processor `KPRCB` page keeps "a copy of the current processor's
kernel CR3 value for easy access":

```text
(conceptual entry/exit)
trap from user  -> load CR3 = kernel PML4   (full kernel map)
   ... service the trap on a KTRANSITION_STACK ...
return to user  -> load CR3 = shadow PML4   (kernel unmapped)
```

**3. PCID optimization.** On PCID-capable CPUs, KVA Shadow uses two tags —
`PCID_KERNEL` and `PCID_USER` — so the CR3 swaps need not flush the whole TLB,
"preservation of the entire TB contents on system service calls and other high
frequency user/kernel transitions."

!!! warning "KVA Shadow is Meltdown-only"
    Like Linux KPTI, KVA Shadow defeats *Meltdown* by unmapping kernel memory; it
    does not stop Spectre v1/v2 (intra-address-space leaks) or L1TF, which need
    their own mitigations (retpoline/IBRS, L1D flush).

## Detection

Not an attack. Observability is operational: `Get-SpeculationControlSettings`
("kernel VA shadow is present/enabled"), and the presence of the shadow CR3 swap
on the syscall/interrupt entry path.

## Mitigation

(*Residual risk / bypass.*) The minimal transition mappings that *must* remain in
the user space are a residual attack surface: research has shown the fixed KVA
Shadow trampoline/transition mappings can be (ab)used to leak KASLR information
("Meltdown Reloaded"), and kernel exploit payloads were adapted to run correctly
under the dual-CR3 regime. KVA Shadow also does nothing for sibling-thread L1TF.

## References

- Microsoft MSRC. *KVA Shadow: Mitigating Meltdown on Windows.* —
  <https://www.microsoft.com/en-us/msrc/blog/2018/03/kva-shadow-mitigating-meltdown-on-windows>
- Blue Frost Security. *Meltdown Reloaded: Breaking Windows KASLR by Leaking KVA Shadow Mappings.* —
  <https://labs.bluefrostsecurity.de/blog/2020/06/30/meltdown-reloaded-breaking-windows-kaslr/>
