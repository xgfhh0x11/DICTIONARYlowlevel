# KPTI (Kernel Page-Table Isolation)

> Give userspace a separate, nearly-kernel-free page table so the kernel's memory isn't mapped while running in user mode — the production mitigation for Meltdown.

## Mechanism

!!! note "Why it works"
    Meltdown (CVE-2017-5754) abuses transient execution: a user instruction that
    reads a kernel address faults, but *before* the fault retires, the speculative
    load already changed cache state, leaking the byte via a
    Flush+Reload channel. This worked because,
    for performance, the kernel was mapped into **every** process's page tables
    (just protected by the supervisor bit) — so the kernel address was
    *translatable* from user mode, which is all the transient load needed.

    **KPTI/PTI** removes the precondition: maintain **two** page-table sets per
    process and switch `CR3` on the user↔kernel boundary.

    - **User page tables:** map userspace plus only the bare minimum kernel
      needed to enter/exit the kernel (entry/exit trampolines, interrupt/IDT
      stubs, the cpu_entry_area). The bulk of kernel memory is **not present**.
    - **Kernel page tables:** the full mapping, used while in the kernel.

    With the secrets simply *unmapped* during user execution, the Meltdown
    transient load has no valid translation to speculate on — there is nothing to
    leak. The invariant restored: *unmapped memory cannot be (speculatively) read.*

## Walkthrough

KPTI is a kernel feature, so the "walkthrough" is operating and observing it
rather than calling an API.

**1. Check whether PTI is active.**

```text
$ cat /sys/devices/system/cpu/vulnerabilities/meltdown
Mitigation: PTI

$ dmesg | grep -i 'page table isolation'
[    0.000000] Kernel/User page tables isolation: enabled
```

**2. Toggle it (for testing on a kernel you own).** PTI is controlled at boot:

```text
# disable (DANGEROUS - reopens Meltdown; test VMs only):
GRUB_CMDLINE_LINUX="... pti=off nopti"

# force enable:
GRUB_CMDLINE_LINUX="... pti=on"
```

**3. See the CR3 switch.** On kernel entry/exit the trampoline swaps CR3 between
the two PGD halves. The user/kernel PGDs are allocated as an order-1 (8 KB) pair;
bit 12 (`PTI_USER_PGTABLE_BIT`) of CR3 selects the half, and the low bits encode
an ASID/PCID so the switch needn't flush the whole TLB:

```text
# entry_SYSCALL_64 trampoline (conceptually):
SWITCH_TO_KERNEL_CR3   # CR3 &= ~PTI_USER_PGTABLE_MASK  -> full kernel map
... handle syscall ...
SWITCH_TO_USER_CR3     # CR3 |=  PTI_USER_PGTABLE_MASK  -> restricted user map
sysretq
```

**4. Measure the cost.** Each syscall/interrupt now pays ~2 CR3 writes
(~hundreds of cycles) and loses some global-page TLB efficiency:

```text
$ perf bench syscall basic           # PTI on vs pti=off
# expect a measurable per-syscall regression (workload dependent),
# largest for syscall-heavy loads; PCID/ASID support softens it.
```

!!! warning "KPTI ≠ KASLR, and is not Spectre"
    KPTI defeats *Meltdown* by unmapping kernel memory; as a side effect it also
    strengthens KASLR against some entry-trampoline leaks. It does **not** stop
    Spectre-v1/v2, which leak within the victim's own address space.

## Detection

Not an attack; observability is operational: the `meltdown` vulnerabilities file,
the boot log line, and `CONFIG_PAGE_TABLE_ISOLATION=y` indicate state.

## Mitigation

(*Bypass / residual risk.*) KPTI addresses Meltdown only. Related transient
attacks need their own fixes — e.g. retpoline/IBRS/eIBRS for Spectre-v2, and on
some CPUs the entry/exit path remains a target for L1TF/MDS, mitigated by L1D
flush and core scheduling rather than by PTI.

## References

- Linux kernel docs. *Page Table Isolation (PTI).* —
  <https://docs.kernel.org/arch/x86/pti.html>
- LWN. *The current state of kernel page-table isolation.* —
  <https://lwn.net/Articles/741878/>
