# Heckler: Breaking Confidential VMs with Malicious Interrupts (CVE-2024-25744)

> The untrusted hypervisor injects controlled non-timer interrupts (notably `int 0x80`) into a confidential VM, making it run handlers with global effects that corrupt its register state and bypass authentication.

## Mechanism

!!! note "Why the boundary breaks"
    AMD SEV-SNP and Intel TDX protect a confidential VM's memory and execution
    from a malicious hypervisor — but the hypervisor still legitimately controls
    **interrupt delivery**. Heckler abuses that: it injects controlled interrupts
    into the CVM at attacker-chosen points. The CVM runs the corresponding
    handler **on behalf of the currently executing user-space process**. Handlers
    with **global effects** — the paper highlights `int 0x80`, the legacy 32-bit
    Linux syscall vector — let the attacker manipulate the CVM's register state
    and alter data/control flow. The crossed invariant: *a confidential VM must
    not let a hypervisor-chosen interrupt change its in-guest computation* — yet
    interrupt delivery is exactly the interface left under hypervisor control.

## Walkthrough

Conceptual attack path from the USENIX Security 2024 paper; illustrative, no
weaponized exploit.

1. The malicious hypervisor times the injection of `int 0x80` into the CVM while
   a target process (e.g. `sshd` or `sudo`) is running.

2. The CVM dispatches the legacy 32-bit syscall handler in the context of that
   process; because the handler has global register/flow effects, the injected
   interrupt perturbs registers/state.

3. The authors demonstrate **bypassing authentication in OpenSSH and sudo**, and
   breaking the execution integrity of C/Java/Julia statistical and
   text-analysis applications on SEV-SNP.

!!! warning "TDX vs SEV-SNP"
    TDX hardware already blocks external injection of vectors 0-30, so TDX is not
    vulnerable to the signal/`int 0x80` variant; the demonstrated breaks are on
    SEV-SNP. Tracked as **CVE-2024-25744** (with CVE-2024-25743).

## Detection

- **In-guest:** Receipt of externally injected interrupts the guest never
  requested (e.g. an `int 0x80` arriving when no 32-bit syscall was issued) is
  the observable anomaly; the Linux kernel patch keys on exactly this.

## Mitigation

- **Kernel patch:** Linux kernel changes detect/block externally injected
  `int 0x80`. On SEV-SNP, **turn off x86 emulation** in the kernel (fixed in
  6.6.7).
- **Hardware direction:** The authors recommend SEV-SNP **"protected interrupt
  delivery"** (Restricted Injection), but note software support is incomplete —
  there is no complete fix for the signal-based variant beyond disabling the
  vulnerable handler path.

## References

- [Heckler abstract (arXiv 2404.03387)](https://arxiv.org/abs/2404.03387)
- [Heckler project page (Ahoi attacks)](https://ahoi-attacks.github.io/heckler/)
