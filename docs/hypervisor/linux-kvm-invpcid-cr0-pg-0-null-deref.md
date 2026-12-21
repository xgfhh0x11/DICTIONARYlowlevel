# Linux KVM INVPCID CR0.PG=0 NULL deref (CVE-2022-1789)

> With shadow paging active, a guest executing INVPCID while paging is disabled (CR0.PG=0) reaches an MMU `invlpg` callback that was never installed, so KVM dereferences a NULL function pointer and crashes the host (guest-to-host denial of service).

## Mechanism

!!! note
    KVM models the guest MMU as a `struct kvm_mmu` whose behavior is dispatched through
    function-pointer callbacks (e.g. `invlpg`) that are wired up depending on the active
    paging mode. The invariant the code relied on was that `kvm_mmu_invpcid_gva()` is only
    reached with an MMU whose `invlpg` callback is populated. That assumption breaks when
    the guest runs **INVPCID with CR0.PG=0** under shadow paging: in that configuration the
    `invlpg` callback is not set, yet the INVPCID emulation path still calls through it,
    dereferencing a **NULL pointer** in host kernel context.

This is a classic missing-callback-guard bug: a per-mode handler is invoked unconditionally
on a code path that can be reached in a mode where the handler was never assigned. It is a
[null-pointer-dereference](../primitive/null-pointer-dereference.md) reachable from an unprivileged guest,
yielding a host crash rather than a privilege escalation.

## Walkthrough

Conceptual reproduction from the upstream fix
(commit `9f46c187e2e6`, "KVM: x86/mmu: fix NULL pointer dereference on guest INVPCID", Paolo Bonzini):

1. Host runs the guest with **shadow paging** (EPT/NPT not in use for this MMU role).
2. Guest disables paging (CR0.PG = 0) and issues an **INVPCID** instruction.
3. KVM emulates INVPCID and calls `kvm_mmu_invpcid_gva()` to invalidate the supplied
   guest-virtual mapping across the current and previous roots.
4. That helper invokes `mmu->invlpg(...)`, but with CR0.PG=0 the `invlpg` callback was
   never installed → NULL function-pointer call → host oops.

!!! warning
    The trigger is fully guest-controlled and needs no special privilege inside the guest
    beyond executing INVPCID with paging off — a low-effort host DoS from a hostile or
    buggy VM.

??? example "Fix shape (conceptual)"
    Guard each callback use:
    ```c
    if (mmu->invlpg)
        mmu->invlpg(vcpu, gva, mmu->root.hpa);
    ```
    applied both for the active PCID and when walking previous roots, rather than adding
    CR0.PG / EFER.LMA mode checks.

## Detection

- **Host kernel oops / panic** with a NULL-deref backtrace through `kvm_mmu_invpcid_gva`
  (and the INVPCID emulation path) is the signature.
- Correlate the crash with a specific guest: a VM that issued INVPCID shortly before the
  fault, especially one toggling CR0.PG.
- Host stability monitoring: unexplained KVM-related panics on hosts running untrusted
  or multi-tenant guests warrant checking kernel version against the patch.

## Mitigation

- **Apply the upstream fix** (commit `9f46c187e2e6`) / vendor backports that guard
  `mmu->invlpg` before calling it.
- Keep host kernels current; distributions shipped this as a stable update in 2022.
- Where patching lags, restrict who can run untrusted guest code on the host, since the
  bug is a reliable guest-triggered host DoS.

See also [linux-kvm-synic-stimer-msr-null-deref](linux-kvm-synic-stimer-msr-null-deref.md)
for a related guest-triggered NULL-deref pattern, and
[null-pointer-dereference](../primitive/null-pointer-dereference.md) for the bug class.

## References

- [Red Hat Bugzilla 2090723 (CVE-2022-1789)](https://bugzilla.redhat.com/show_bug.cgi?id=2090723)
- [oss-security: CVE-2022-1789 announcement](https://www.openwall.com/lists/oss-security/2022/05/25/2)
- [Upstream fix commit 9f46c187e2e6 (torvalds/linux)](https://github.com/torvalds/linux/commit/9f46c187e2e680ecd9de7983e4d081c3391acc76)
- [Ubuntu CVE-2022-1789](https://ubuntu.com/security/CVE-2022-1789)
