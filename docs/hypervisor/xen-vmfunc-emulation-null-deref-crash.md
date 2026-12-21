# Xen VMFUNC emulation NULL deref crash (CVE-2016-10025)

> XSA-203: the HVM instruction emulator calls an optional `vmfunc` handler hook without checking it for NULL, so on AMD SVM hosts (where the hook is unset) emulating VMFUNC dereferences NULL and crashes Xen.

## Mechanism

!!! note "Bug class: missing NULL check on an optional handler pointer"
    Xen's `hvm_emulate_ops` table carries function pointers for instructions the
    emulator may need to handle. When Intel VMX `VMFUNC` leaf-0 support was
    added, a new optional hook `hvmemul_vmfunc` was introduced and is
    **intentionally left NULL on non-VMX platforms** (AMD SVM has no VMFUNC).
    The invariant that was violated: an *optional* op pointer must be checked
    before it is called. The emulator's VMFUNC path performed an indirect call
    through the hook without first verifying it was non-NULL. On AMD SVM the
    pointer is NULL, so a guest that gets VMFUNC into the emulation path causes
    a call through address 0 — a fatal dereference in hypervisor context. The
    boundary crossed is host availability: a guest reliably crashes Xen.

## Walkthrough

!!! warning "Conceptual only"
    Based on the public, patched XSA-203 advisory.

Logical steps:

1. On an **AMD SVM** host, an HVM guest causes the `VMFUNC` instruction to be
   routed into Xen's x86 instruction emulator.
2. The emulator reaches the VMFUNC handling case and performs an indirect call
   through `hvm_emulate_ops->vmfunc`.
3. On SVM that hook is NULL (VMFUNC is an Intel-only feature), and no NULL guard
   precedes the call.
4. Xen dereferences NULL and crashes → host **Denial of Service**.

Only HVM guests can reach the emulator path; PV guests cannot. Intel VMX hosts
are not affected because there the hook is populated. The fix adds the missing
NULL check before invoking the VMFUNC handler.

## Detection

- A host crash / hypervisor panic with a fault at or near a NULL instruction
  pointer, correlated to a specific HVM guest, on **AMD** hardware.
- Crash dumps showing the fault inside the HVM x86 emulator's VMFUNC handling.
- Scope to AMD SVM hosts running HVM guests on Xen 4.6+ — Intel hosts and PV
  guests are out of scope, which narrows triage quickly.

## Mitigation

- **Patch.** Apply XSA-203 for your Xen branch (fixes shipped for
  xen-unstable, 4.8.x, 4.7.x, 4.6.x). The patch adds the NULL guard before the
  VMFUNC handler call.
- On unpatched AMD hosts, restrict untrusted HVM guests; there is no
  configuration toggle that removes the vulnerable emulator path.

## References

- [Xen Security Advisory XSA-203 (CVE-2016-10025)](https://xenbits.xen.org/xsa/advisory-203.html)
- [NVD: CVE-2016-10025](https://nvd.nist.gov/vuln/detail/CVE-2016-10025)
