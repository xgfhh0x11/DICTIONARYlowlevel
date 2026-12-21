# commit_creds(prepare_kernel_cred(0))

> The classic credential-swap finalizer: install a fresh root credential onto the current task once you can call kernel functions.

## Mechanism

`struct cred *prepare_kernel_cred(struct task_struct *daemon)` allocates a fresh credential structure. Historically, passing `NULL`/`0` produced a default credential with uid/gid 0, no supplementary groups, and full capabilities (derived from `init_cred`). `int commit_creds(struct cred *new)` then installs that credential onto the current task, updating both `task->real_cred` and `task->cred`.

!!! note
    `commit_creds(prepare_kernel_cred(0))` atomically makes the calling task fully root using valid, reference-counted structures — no heap address needs to be known. It is the standard finalizer once you have kernel-mode code execution (ROP) or a way to invoke kernel functions (e.g. an eBPF helper-call confusion). Compared to a direct `cred`-field overwrite, it produces a consistent, RCU-safe credential rather than mutating an existing one in place.

## Walkthrough

Resolve both symbols from `/proc/kallsyms` (or from a KASLR base + offset). The shellcode form:

```asm
xor    rdi, rdi            ; arg = 0
movabs rax, prepare_kernel_cred
call   rax
mov    rdi, rax            ; new cred = return value
movabs rax, commit_creds
call   rax
; then iretq / KPTI trampoline back to userland and spawn a shell
```

In a pure-ROP chain this is split into two stages: set `rdi=0` via `pop rdi; ret`, call `prepare_kernel_cred`, stash `rax`, then `pop rdi` the saved cred and call `commit_creds`. After returning to userland, `getuid()` returns 0 and `system("/bin/sh")` yields a root shell.

!!! warning "Kernel-version footgun (Linux 6.2+)"
    Commit `397d425dc26d` "cred: Do not default to init_cred in prepare_kernel_cred()" (Kees Cook, merged in Linux 6.2) added `if (WARN_ON_ONCE(!daemon)) return NULL;`. On post-6.2 kernels `prepare_kernel_cred(NULL)` returns **NULL**, so `commit_creds(NULL)` no longer roots you and may oops. The exploit-dev equivalent is to pass `&init_task` (a KASLR-relative symbol) instead of `0`: `prepare_kernel_cred(&init_task)` still derives root creds. This anti-exploitation hardening forces attackers to supply a suitably-privileged `task_struct` pointer.

## Mitigation

The `prepare_kernel_cred(NULL)` → NULL change (6.2+) breaks the literal `prepare_kernel_cred(0)` form. Control-flow integrity (CFI/FineIBT) and `CONFIG_RANDSTRUCT` raise the bar for the ROP path that reaches these calls, pushing attackers toward data-only finalizers like `modprobe_path` overwrite instead.

## References

- [Learning Linux Kernel Exploitation - Part 3 (lkmidas)](https://lkmidas.github.io/posts/20210205-linux-kernel-pwn-part-3/)
- [cred: Do not default to init_cred in prepare_kernel_cred() (LKML)](https://lkml.kernel.org/linux-cifs/20221026232943.never.775-kees@kernel.org/)
