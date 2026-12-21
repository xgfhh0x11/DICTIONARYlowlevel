# KVM AMD SVM LBR save/restore info leak (L2->L0)

> A nested-SVM state-management bug (CVE-2026-46014) where KVM mishandles save/restore of the AMD Last Branch Record (LBR) MSRs across an L2->L0 transition, so stale L2 branch-record state survives the boundary and leaks control-flow information between virtualization contexts.

## Mechanism

!!! note
    AMD's LBR feature records the most-recent taken branches (jumps, calls,
    returns) into a small bank of MSRs (e.g. `DEBUGCTL`/`DbgCtl`, the LBR
    `FROM`/`TO` records). Those MSRs are per-logical-CPU global state — the CPU
    does not automatically context-switch them across a `VMRUN`/`#VMEXIT`. The
    hypervisor is therefore responsible for saving the outgoing context's LBR
    state and loading the incoming context's state on every world switch.

    In **nested** SVM, an L2 guest's exit can be routed directly to **L0**
    (a `#VMEXIT` that L0 handles without bouncing through L1). At that moment L0
    must persist the L2 LBR MSRs and restore its own (L0/L1) values. CVE-2026-46014
    is a logic error in that path: on the L2->L0 transition the LBR MSRs are left
    holding **stale L2 values** (or are restored from the wrong VMCB context —
    `vmcb01` vs `vmcb02`). The isolation invariant that is broken is *CPU-state
    confinement*: branch-record state produced while running one VM is observable
    after the world switch into another context. Branch addresses are control-flow
    information, so this is an **information-disclosure** primitive across the
    nested-virt boundary (e.g. defeating KASLR, leaking secret-dependent control
    flow), and corrupted DbgCtl/LBR-enable state can further destabilise the host.

## Walkthrough

This is based on the public, patched CVE-2026-46014 description; the fix lives in
KVM's nested SVM code (`arch/x86/kvm/svm/`). Conceptual reproduction path:

1. On an AMD host with nested SVM enabled (`kvm_amd.nested=1`), run an L1
   hypervisor (KVM-in-KVM) that itself runs an L2 guest.
2. Enable LBR in L2 (set the LBR-enable bit in `DEBUGCTL`). L2 generates a stream
   of branches whose `FROM`/`TO` records land in the LBR MSRs.
3. Force an L2->L0 exit that KVM services directly. Because of the save/restore
   logic error, KVM does not correctly persist/clear the L2 LBR MSRs for the
   incoming context.
4. The next context to read the LBR MSRs observes residual L2 branch records —
   control-flow state that crossed the isolation boundary.

!!! warning
    Do not treat LBR/DbgCtl as automatically isolated by the CPU. They are sticky
    per-pCPU MSRs; any missed save/restore on a world switch is a cross-VM leak.
    Treat this as illustrative — a real chain depends on exact kernel version and
    LBR virtualization (`LBR_CTL`) settings; keep the specifics conceptual.

## Detection

- Host telemetry: an L2 able to read non-zero LBR records it never produced, or
  LBR/DbgCtl values inconsistent with the running context, indicates leakage.
- For defenders auditing a kernel: check whether the nested-SVM world-switch path
  saves/restores LBR MSRs symmetrically for both `vmcb01` and `vmcb02` contexts.
- Patched kernels include the fix; verify the running kernel version against the
  vendor advisory for CVE-2026-46014.

## Mitigation

- Apply the kernel update that fixes CVE-2026-46014 (correct LBR save/restore on
  every L2<->L0 transition).
- If patching is not yet possible, disable nested virtualization on AMD
  (`kvm_amd.nested=0`) and/or avoid exposing LBR to untrusted nested guests.
- Restrict nested virtualization to trusted tenants.

## References

- "CVE-2026-46014: KVM AMD SVM LBR Save/Restore Bug Threatens Nested
  Virtualization Security." https://windowsnews.ai/article/cve-2026-46014-kvm-amd-svm-lbr-saverestore-bug-threatens-nested-virtualization-security.420368
