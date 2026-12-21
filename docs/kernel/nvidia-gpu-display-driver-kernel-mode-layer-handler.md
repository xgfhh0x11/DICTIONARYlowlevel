# NVIDIA GPU Display Driver kernel mode layer handler vulnerabilities (CVE-2025-33217 / 33218 / 33219 / 33220)

> A cluster of NVIDIA display-driver kernel-mode-layer flaws — use-after-free and integer overflow in `nvlddmkm.sys`/`nvidia.ko` and a vGPU manager bug — each reachable by a low-privileged local actor for code execution and privilege escalation.

## Mechanism

!!! note "Why the kernel-mode layer is the attack surface"
    The NVIDIA GPU display driver runs a large kernel-mode component — `nvlddmkm.sys`
    on Windows, `nvidia.ko` on Linux — that exposes a *kernel mode layer (KML)
    handler*: the dispatch surface servicing ioctl/escape requests from the
    user-mode driver. Any unprivileged process that can open the GPU device can
    reach this handler, so a memory-safety bug there is directly exploitable for
    local privilege escalation. The vGPU manager extends the same surface across a
    virtualization boundary, where a guest VM drives the host's GPU manager.

    This NVIDIA security bulletin groups four CVEs in that surface. All are local
    (`AV:L`), low-privilege (`PR:L`), no-user-interaction bugs scored CVSS v3.1
    **7.8** with full confidentiality/integrity/availability impact, and any of
    them can yield code execution, escalation of privileges, data tampering,
    denial of service, or information disclosure.

    - **CVE-2025-33217 — Windows `nvlddmkm.sys`, use-after-free.** The handler
      frees a memory object but fails to invalidate the pointers referring to it.
      A later access through a dangling pointer reaches memory that may have been
      reallocated for another purpose or refilled with attacker data — the classic
      UAF road to controlled-object reuse and kernel code execution.

    - **CVE-2025-33218 — Windows `nvlddmkm.sys`, integer overflow.** A size or
      count computed in the handler can overflow/wrap, so a later allocation or
      bounds check uses a too-small value and a subsequent copy or index runs out
      of bounds. See [integer-overflow-wraparound](../primitive/integer-overflow-wraparound.md).

    - **CVE-2025-33219 — Linux `nvidia.ko` kernel module, integer overflow /
      wraparound.** The same overflow class on the Linux KML; an attacker-supplied
      length wraps and the kernel under-allocates relative to what it copies.

    - **CVE-2025-33220 — vGPU Virtual GPU Manager.** A flaw in the GPU manager
      reachable from a guest VM, raising the possibility of host compromise /
      hypervisor-boundary crossing from a malicious guest.

    The common invariant violated across the set: a request originating outside
    the trust boundary (user mode, or a guest VM) must be fully validated — its
    sizes must not wrap, and freed objects must not remain reachable — before the
    kernel handler acts on it.

## Walkthrough

NVIDIA's bulletin does not publish per-CVE proof-of-concept detail, so the
generic kernel-mode-driver exploitation flow applies:

1. **Reach the handler.** Open the GPU device from an unprivileged process
   (Windows: a handle to the display adapter; Linux: `/dev/nvidia*`), then issue
   the ioctl/escape that the user-mode driver normally uses to reach the KML.

2. **Drive the specific bug.**
   - For the UAF (33217): trigger the free, then race or re-enter to access the
     object after free.
   - For the integer overflows (33218/33219): supply a length/count that wraps so
     the kernel under-allocates, then overflow the short buffer.

3. **Groom and reclaim.** Spray controlled kernel allocations of the right size to
   reclaim the freed/short object, so the corrupted access lands on attacker data
   — see [pool-feng-shui](pool-feng-shui.md) on Windows (slab grooming is the
   Linux analogue).

4. **Escalate.** Use the resulting controlled write to obtain kernel R/W and steal
   a SYSTEM/root token via
   [access-token-theft-via-arbitrary-kernel-r-w](access-token-theft-via-arbitrary-kernel-r-w.md).

   For the vGPU case (33220) the equivalent steps run inside a guest VM against the
   host GPU manager.

!!! warning "Conceptual, not a recipe"
    NVIDIA's advisory withholds offsets, struct fields, and the exact handler
    entry points. The bug *classes* (UAF / integer overflow) and the affected
    components are confirmed by the bulletin; the concrete exploitation primitives
    are not published and are left intentionally generic here.

## Mitigation

- Update the NVIDIA GPU display driver to a fixed branch. Per the bulletin, fixed
  Windows versions include **591.59 (R590)**, **582.16 (R580)**, **573.96 (R570)**,
  and **539.64 (R535)**; apply the corresponding vGPU/Linux updates from the
  bulletin for those CVEs.
- On multi-tenant/virtualized hosts, prioritise CVE-2025-33220 (vGPU manager)
  because of the guest-to-host exposure.

## References

- [Security Bulletin: NVIDIA GPU Display Driver — multiple vulnerabilities in the kernel mode layer handler (NVIDIA)](https://nvidia.custhelp.com/app/answers/detail/a_id/4398)
- [NVIDIA GPU Display Driver Vulnerabilities Allows Code Execution and Privilege Escalation (Cyber Security News)](https://cybersecuritynews.com/nvidia-gpu-display-driver-code-execution-vulnerability/)
- [CVE-2025-33217: NVIDIA Display Driver Use After Free Flaw (SentinelOne)](https://www.sentinelone.com/vulnerability-database/cve-2025-33217/)
