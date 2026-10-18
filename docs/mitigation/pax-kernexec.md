# PaX KERNEXEC

> PaX/grsecurity mechanism enforcing W^X inside the kernel: kernel data is never executable and critical kernel structures are read-only, so a kernel write primitive cannot turn data into code.

## Mechanism

!!! note
    KERNEXEC enforces the kernel-side **W^X (write XOR execute)** invariant:
    *"kernel memory must never be executable [where it is writable], and no W^X
    violations can occur within kernel space."* It is the in-kernel analogue of
    NX/DEP for userland. The point is to deny the classic "write shellcode into
    a kernel data page, then jump to it" step: if every writable kernel page is
    non-executable and every executable kernel page is read-only, an attacker
    with a kernel write primitive has nowhere to place and run injected code.
    KERNEXEC also hardens the structures that decide control flow — making the
    *"syscall table, IDT, GDT, [and] page tables read-only"* — so they cannot be
    rewritten into a jump table.

KERNEXEC predates and overlaps with hardware SMEP and with the upstream
`CONFIG_STRICT_KERNEL_RWX` W^X enforcement; it provides the guarantee even on
CPUs lacking the relevant hardware bit, and extends it to tables that stock
kernels historically left writable.

## Walkthrough

Implementation differs by architecture (per PaX documentation):

- **i386**: uses *"code segment limit excluding userland"* — the kernel code
  segment is sized so that userland (and non-text kernel) addresses fall
  outside it and cannot be executed from supervisor mode. This is a
  segmentation trick available on 32-bit x86 where segment limits are still
  honored.
- **amd64**: segment limits are not enforced, so KERNEXEC relies on a
  **compiler plugin** for *"function pointer / return address handling"* plus
  paging: data pages are marked NX and the sensitive tables above are made
  read-only.

Representative protected set (from the documentation): syscall table, IDT, GDT,
page tables made read-only; data pages marked non-executable.

```text
# conceptual outcome KERNEXEC guarantees
kernel .text   : r-x , read-only  (cannot be made writable from a stray write)
kernel data    : rw- , NX         (cannot be executed even if attacker writes it)
IDT/GDT/pgd    : r-- , read-only  (cannot be rewritten into a control table)
```

To check whether a PaX-hardened kernel has it enabled, defenders inspect the
kernel configuration and boot `dmesg` for PaX/KERNEXEC initialization messages
(exact strings depend on the grsecurity/PaX revision; treat specific banner
text as `unverified` unless confirmed against your build).

## Mitigation

KERNEXEC is itself a mitigation. Relative to upstream, it maps onto
[SMEP](supervisor-mode-execution-prevention.md) (no supervisor execution of
user pages) combined with `CONFIG_STRICT_KERNEL_RWX` (kernel W^X), but adds
read-only protection of control tables and works without the hardware feature.
It pairs with [PaX UDEREF](pax-uderef.md), which covers the *data*-access side
of user/kernel separation, and it directly raises the bar against
page-table manipulation by keeping the page
tables themselves read-only.

## References

- [PaX KERNEXEC documentation (grsecurity)](https://pax.grsecurity.net/docs/kernexec.txt)
- grsecurity-101-tutorials: kernel_mitigation.md (hardenedlinux)
- [Kernel Self-Protection — The Linux Kernel documentation](https://www.kernel.org/doc/html/latest/security/self-protection.html)
