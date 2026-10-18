# Windows Kernel CFG

> Control Flow Guard applied to the Windows kernel: indirect calls in `ntoskrnl` are validated against a kCFG bitmap of legal targets, and with HVCI the bitmap is made immutable to kernel-mode writes so even an arbitrary kernel write cannot widen the target set.

## Mechanism

!!! note "Why it works"
    Kernel CFG (kCFG) is the kernel-mode form of
    [Control Flow Guard](windows-control-flow-guard.md): "The Windows kernel has been
    compiled with CFG ... since Windows 10 RS2 - when it came to the kernel." It
    enforces the same forward-edge invariant inside `ntoskrnl` — an indirect call may
    only reach a function the build proved is a valid target.

    - "The CFG bitmap consists of all 'valid' functions used in control-flow
      transfers. The CFG dispatch functions check this bitmap when an indirect-
      function call happens to ensure that a function pointer is not overwritten with
      a malicious function." The kernel bitmap is referenced as
      `nt!guard_icall_bitmap`.
    - The hard problem in the kernel is protecting the bitmap itself: historically
      the kernel "was the highest security boundary," so a kernel write primitive
      could simply flip bits to whitelist a malicious target. kCFG is therefore "only
      *fully* enabled when HVCI is enabled."
    - Under Virtualization-Based Security / HVCI, **SLAT/EPT** protects the bitmap:
      "although the PTE for the kCFG bitmap says it is writable, the EPTE can enforce
      that this page is *not* writable." An attempt to overwrite the bitmap from
      kernel mode takes an access violation, so even an arbitrary-write primitive
      cannot extend the set of valid call targets.

    Invariant: *a kernel indirect call resolves only to a build-time valid target,
    and the authority that defines "valid" (the bitmap) sits behind the hypervisor's
    second-level translation where ring-0 code cannot edit it.*

## Walkthrough

**1. kCFG depends on VBS/HVCI for full enforcement.** Without VBS, kCFG has only
limited functionality; with HVCI the bitmap is EPT-protected. Memory integrity
(HVCI) state is visible in Windows Security > Core isolation, or via the
`HypervisorEnforcedCodeIntegrity` settings.

**2. The dispatch check guards kernel function pointers.** An indirect call through
a kernel function pointer is routed through the kCFG dispatch routine, which indexes
`nt!guard_icall_bitmap` for the target and bug-checks if the bit is clear.

**3. The bitmap is immutable under HVCI.** Demonstrating the protection: a kernel
write-what-where aimed at the kCFG bitmap page faults rather than succeeding,
"because ... the EPTE can enforce that this page is *not* writable."

!!! warning "kCFG protects pointers, not return addresses"
    "kCFG protects function pointers but does not protect return addresses." It is a
    forward-edge control only.

## Detection

HVCI/VBS status (`msinfo32`, `Device Guard` properties) indicates whether kCFG is
fully enforced. A kCFG violation manifests as a kernel bug check rather than a
silent redirect.

## Mitigation

(*Residual risk / how it's bypassed.*) Because "kCFG doesn't inspect *backwards*
edge control-flow transfers like `ret`," kernel ROP is the canonical bypass: "A
kernel-mode ROP chain can be instrumented to call into any kernel-mode API while
redirecting execution in a way that doesn't trigger Kernel Control Flow Guard."
The backward edge must instead be covered by kernel-mode
[hardware-enforced stack protection](windows-hardware-enforced-stack-protection.md)
(KCET shadow stacks, themselves requiring HVCI). On the forward edge the whitelist
is coarse — any bitmap-valid function entry is reachable — and **data-only**
attacks that corrupt state without diverting control flow stay HVCI-compliant and
evade kCFG entirely. Without VBS/HVCI the bitmap is writable, collapsing the
guarantee. kCFG is one layer alongside user-mode
[CFG](windows-control-flow-guard.md)/[XFG](windows-extended-flow-guard.md).

## References

- Connor McGarr. *Exploit Development: No Code Execution? No Problem! Living The Age
  of VBS, HVCI, and Kernel CFG.* — <https://connormcgarr.github.io/hvci/>
- Connor McGarr. *Exploit Development: Investigating Kernel Mode Shadow Stacks on
  Windows.* — <https://connormcgarr.github.io/km-shadow-stacks/>
- Microsoft Learn. *Control Flow Guard for platform security.* —
  <https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard>
