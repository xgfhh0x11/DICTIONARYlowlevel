# ret2usr

> Overwrite a kernel code pointer so that, while running in ring 0, control flow jumps to attacker-controlled code or data living at a *userspace* virtual address.

## Mechanism

Historically the kernel and the current user process share one address space: kernel pages and user pages are both mapped (with different protection bits) by the same page tables. A kernel virtual address and a user virtual address are therefore simultaneously reachable while the CPU is in supervisor mode.

!!! note
    ret2usr corrupts a kernel-controlled pointer — a saved **return address**, a **function pointer**, or a **dispatch-table entry** — and aims it at a *userland* address the attacker has already populated. Because the user mapping is live in ring 0, the kernel speculatively/architecturally fetches and runs attacker data with kernel privileges. The classic payload is a tiny userland stub that calls `commit_creds(prepare_kernel_cred(0))` to make the current task root, then returns cleanly to userspace.

This is the cheapest possible escalation primitive: the attacker controls the entire payload trivially (it is just a normal userspace buffer/function), with no need to leak the kernel base or build a ROP chain.

## Walkthrough

A minimal ret2usr escalation once a kernel pointer can be overwritten:

```c
// 1. Userland payload that the kernel will be tricked into running.
void __attribute__((regparm(0))) payload(void) {
    commit_creds(prepare_kernel_cred(0));   // resolve addrs first (e.g. /proc/kallsyms)
}

// 2. Userland frame for clean return to ring 3 (iretq target).
struct trap_frame { void *rip; uint64_t cs, rflags, rsp, ss; } tf;
void save_state(void){ asm volatile("mov %%cs,%0; mov %%ss,%1; mov %%rsp,%2; pushfq; pop %3;"
                                     : "=m"(tf.cs),"=m"(tf.ss),"=m"(tf.rsp),"=m"(tf.rflags)); }

// 3. Trigger the bug so a kernel function pointer == &payload, then enter the kernel path.
```

Expected result: the corrupted handler executes `payload` in ring 0; afterwards `getuid()` returns `0`.

## Mitigation

Hardware and software defenses break the "kernel runs user address" assumption:

- **SMEP** (Supervisor Mode Execution Prevention, a CR4 bit on x86) faults if the kernel *executes* a user page — kills "jump to userspace shellcode".
- **SMAP** (CR4) faults if the kernel *reads/writes* a user page — kills using user pages as fake kernel data.
- **PXN** (ARM, *Privileged eXecute Never*) is the SMEP analogue.
- **KPTI** unmaps most kernel pages while in user mode (separate page tables), and PaX/grsecorca's **KERNEXEC/UDEREF** and **kGuard** add software CFI-style checks.

!!! warning
    SMEP is frequently bypassed by kernel ROP that flips the SMEP bit in CR4 (`native_write_cr4`) before pivoting to userspace, or sidestepped entirely by `ret2dir`, which aliases attacker-controlled user pages into the kernel `physmap` so the hijacked pointer resolves to a *kernel* address.

## References

- [ret2dir: Rethinking Kernel Isolation (Kemerlis et al., USENIX Security 2014)](https://www.usenix.org/system/files/conference/usenixsecurity14/sec14-paper-kemerlis.pdf)
- [ret2dir: Deconstructing Kernel Isolation (Black Hat EU 2014 whitepaper)](https://www.blackhat.com/docs/eu-14/materials/eu-14-Kemerlis-Ret2dir-Deconstructing-Kernel-Isolation-wp.pdf)
