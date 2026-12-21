# KVM AMD nested interrupt-shadow int_ctl desync
> CVE-2026-45987: on AMD nested SVM, interrupt-shadow / `int_ctl` state is not correctly synchronized into `vmcb02` on an L2 restore path, leaving the L2 vCPU with interrupts wrongly masked so it can hang.

## Mechanism

!!! note "Bug class: nested control-field desynchronization (vmcb01 -> vmcb02)"
    This is a **state-synchronization** flaw in KVM's AMD SVM nested
    virtualization. The affected boundary is **L1 <-> L0** consistency for the
    state KVM presents to **L2**. The reported impact is a **liveness/DoS**
    condition (L2 hangs), not a privilege-crossing escape.

    On AMD SVM, the host runs the nested guest (L2) from a host-built control
    block conventionally called **`vmcb02`**, which KVM populates from the L1
    hypervisor's guest control block (`vmcb12`) and the host's own
    (`vmcb01`). The `int_ctl` field carries virtual-interrupt control state —
    including the bit that represents a pending **interrupt shadow** (the
    one-instruction window after `STI`/`MOV SS` during which interrupts are
    blocked).

    The reported bug is that on a particular **restore** path (re-entering L2
    without going through the normal nested VM-entry that copies L1's control
    fields), the interrupt-shadow portion of `int_ctl` is **not re-injected**
    into `vmcb02`. The L2 vCPU therefore resumes with its interrupt-shadow /
    virtual-IRQ state inconsistent with what L1 intended — effectively
    interrupts masked — so it can stop making forward progress and hang.

    !!! warning "Detail confidence"
        The high-level class (missing interrupt-shadow / `int_ctl`
        re-synchronization into `vmcb02` on an L2 restore) is from the cited
        public writeup. The **exact** changed field semantics, function names,
        and the upstream commit hash were **not** confirmed against a primary
        kernel.org/lore source at time of writing — treat field-level and
        diff-level specifics below as conceptual/illustrative.

## Walkthrough

Conceptual reproduction path (AMD host, nested SVM enabled):

1. L0 host runs KVM (`kvm_amd nested=1`); L1 is a guest hypervisor running an
   L2 guest.
2. L2 executes in a state where an interrupt shadow is pending (e.g. just after
   `STI`), and a save/restore of L2 state occurs (the path that bypasses the
   normal `nested_svm_vmrun` field copy).
3. On restore, the interrupt-shadow bit that should be reflected in
   `vmcb02.control.int_ctl` is dropped, so L2 resumes with virtual interrupts
   wrongly masked.
4. L2 waits indefinitely for an interrupt that the masked state prevents from
   being delivered — the guest appears hung.

??? example "Conceptual shape of the fix (illustrative — NOT verbatim)"
    ```c
    /* On the L2 restore path, re-synchronize the pending interrupt-shadow
     * state into vmcb02's int_ctl so the guest does not resume with
     * interrupts incorrectly masked. */
    if (nested_interrupt_shadow_pending(svm))
            svm->nested.vmcb02.ptr->control.int_ctl |= /* V_* shadow bit */;
    ```

    Expected effect: after the fix, an L2 restored into a pending
    interrupt-shadow window resumes with the correct `int_ctl` state and
    interrupts are delivered normally, so the guest no longer hangs.

!!! warning "Do not treat as a verified diff"
    The fragment above is a conceptual reconstruction of the bug class, not a
    confirmed patch from a primary source. Field names and bit identifiers are
    placeholders pending the upstream commit.

## Detection

- AMD hosts with nested virtualization (`kvm_amd nested=1`): **L2 guests that
  hang / stop responding after a save-restore or migration-style operation**,
  with the L1 vCPU otherwise healthy.
- No host crash and no privilege escalation expected — symptom is guest
  liveness loss, which is easy to misattribute to the guest OS.
- Correlate hangs with KVM/QEMU save-restore or snapshot operations on
  nested-SVM workloads.

## Mitigation

- Apply the patched Linux kernel that re-synchronizes interrupt-shadow /
  `int_ctl` state on the L2 restore path. Per the cited writeup the issue was
  introduced around Linux 5.12 and fixed in stable/mainline updates released in
  2026; track your distribution's advisory for the exact backport.
  *(Exact fixed version strings and the upstream commit hash are unverified
  here — confirm against the kernel.org/stable changelog before quoting.)*
- **Workaround:** disable nested virtualization for affected guests
  (`modprobe kvm_amd nested=0`), which removes the surface entirely.

## References

- [MSRC Security Update Guide — CVE-2026-45987: "KVM: nSVM: Sync interrupt shadow to cached vmcb12 after VMRUN of L2"](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-45987)
- [lore/openwall linux-kernel: KVM: nSVM nested_vmcb02_recalc_intercepts() (vmcb01/vmcb12/vmcb02, int_ctl, V_INTR_MASKING)](https://lists.openwall.net/linux-kernel/2026/02/18/1292)
- [windowsnews.ai: CVE-2026-45987 — KVM flaw in AMD nested virtualization can hang L2 guests after restore](https://windowsnews.ai/article/cve-2026-45987-linux-kernel-kvm-flaw-in-amd-nested-virtualization-can-hang-l2-guests-after-restore.420454)
