# NPT-based hooking (AMD nested page table hook)

> A stealth hooking technique where a thin AMD hypervisor uses Nested Page Tables (NPT) to present two views of a code page — a benign "read" copy and a hooked "execute" copy — so reads see the original bytes while execution lands on the patched (e.g. `INT3`/detour) page.

## Mechanism

!!! note
    NPT is AMD's second-level address translation (guest-physical -> host-physical),
    the analogue of Intel EPT. A hypervisor can mark a guest page with restricted NPT
    permissions so that *executing* it versus *reading* it takes different paths. The
    classic hook keeps two physical copies of a target code page:

    - an **execute view** mapped to the *hooked* copy (containing the detour /
      breakpoint), and
    - a **read/write view** mapped to the *original* copy.

    By toggling NPT permissions and (on a fault) switching which copy backs the
    guest-physical address, the hypervisor ensures the CPU fetches hooked bytes when
    running the function but returns original bytes to any code or integrity checker
    that *reads* the page — defeating in-guest tamper checks. The invariant abused is
    that SLAT permission/mapping is invisible to the guest: the guest sees one
    address but the hypervisor silently redirects fetch vs. read.

    AMD adds a wrinkle: **NPT has no execute-only encoding** (an executable page must
    also be readable), and classic AMD-V lacks Intel's Monitor Trap Flag. So
    implementations toggle permissions and **single-step** (re-faulting) to safely
    replay the original instruction(s) at the hook site before reinstalling
    protection. This is the AMD counterpart of Intel
    [EPT-based stealth hooking](ept-based-stealth-hooking.md) /
    [EPT remapping](ept-remapping.md).

## Walkthrough

Public reference: SimpleSvmHook (tandasat) and the secret.club introspection writeup.
Conceptual flow:

1. The hypervisor allocates a shadow (hooked) copy of the target code page and
   writes the detour (e.g. a `int3`/`vmmcall` at the prologue).
2. It configures NPT so the guest-physical page is **execute-restricted**; a guest
   execute fetch triggers an NPT fault (`#NPF`) -> VM-exit.
3. On the execute fault, the hypervisor remaps the page to the **hooked** copy and
   resumes; the CPU fetches the detour, transferring control to the handler.
4. To let the original instruction proceed, it temporarily restores the original
   page with RWX, single-steps one instruction, then re-applies the
   execute-restricted hooked mapping.
5. Any *read* of the page is served from the original copy, so integrity checks see
   pristine bytes.

Expected observable: the function is intercepted, yet memory reads of its bytes look
unmodified.

!!! warning
    The RWX/single-step dance is racy and AMD-specific (no execute-only, no MTF).
    The single-stepping/permission toggling adds measurable VM-exit latency — the
    very signal used to *detect* such hooks (see below).

## Detection

- See [NPT-hook detection via single-step redirection](npt-hook-detection-via-single-step-redirection.md):
  probe for read/execute view divergence and time the hook site.
- `RDTSC`-based timing of the hooked page shows the extra VM-exit/single-step cost
  versus an un-hooked page.

## Mitigation

- Defensive integrity checks should compare *executed* bytes (not just read bytes),
  e.g. via the hypervisor itself or measured-launch attestation.
- On confidential-VM platforms, SLAT-level redirection of guest code is constrained
  by memory encryption / integrity, reducing this surface.

## References

- tandasat — SimpleSvmHook (NPT-based hooking research hypervisor).
  https://github.com/tandasat/SimpleSvmHook
- secret.club — "Hypervisors for Memory Introspection and Reverse Engineering."
  https://secret.club/2025/06/02/hypervisors-for-memory-introspection-and-reverse-engineering.html
