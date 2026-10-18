# Seccomp syscall filtering

> Linux seccomp (`SECCOMP_MODE_STRICT` / `SECCOMP_MODE_FILTER`) installs a classic-BPF program — via `prctl(PR_SET_SECCOMP, ...)` or `seccomp(2)` — that inspects each syscall's number and arguments and returns an action (kill, errno, trap, allow), shrinking the kernel attack surface reachable from a compromised process.

## Mechanism

!!! note "Why it works"
    Every privilege-escalation or sandbox-escape exploit ultimately reaches the
    kernel through the **syscall interface**. The kernel is a huge attack
    surface (hundreds of syscalls, each with sub-commands and driver paths); most
    programs need only a tiny subset. Seccomp enforces the principle of *least
    syscall*: it interposes a filter at the syscall entry boundary so that a
    process voluntarily and *irrevocably* renounces the calls it does not need.

    Two modes exist:

    - **`SECCOMP_MODE_STRICT`** — the thread may call only `read(2)`, `write(2)`,
      `_exit(2)` (not `exit_group(2)`), and `sigreturn(2)`; anything else gets
      `SIGKILL`.
    - **`SECCOMP_MODE_FILTER`** ("seccomp-bpf") — the process supplies a classic
      **BPF** program that runs over a read-only `struct seccomp_data` for each
      syscall and returns an action.

    The security invariant is **monotonic, unprivileged self-restriction**: a
    filter, once installed, "cannot be removed," and it applies to the calling
    thread and all of its future children. Because an unprivileged process can
    only ever *reduce* its own privileges, the filter must first establish that
    it grants no new ones: the task must call `prctl(PR_SET_NO_NEW_PRIVS, 1)` (or
    hold `CAP_SYS_ADMIN`), otherwise the install returns `-EACCES`. This is what
    lets seccomp be applied safely by ordinary, untrusted code — the kernel knows
    it can never be tricked into *granting* access.

## Walkthrough

**1. Strict mode** (the minimal sandbox):

```c
#include <sys/prctl.h>
#include <linux/seccomp.h>
prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);   /* only read/write/_exit/sigreturn now */
```

**2. The data the filter sees.** The BPF program is evaluated over:

```c
struct seccomp_data {
    int   nr;                    /* system call number              */
    __u32 arch;                  /* AUDIT_ARCH_* (calling convention)*/
    __u64 instruction_pointer;   /* CPU IP at the syscall            */
    __u64 args[6];               /* up to 6 syscall arguments        */
};
```

**3. A raw classic-BPF filter** — allow only the listed syscalls, kill otherwise
(arch check first to avoid number/ABI confusion):

```c
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <sys/prctl.h>

struct sock_filter prog[] = {
    /* load arch and reject anything but x86-64 */
    BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

    /* load syscall number */
    BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_read,  3, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_write, 2, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_exit,  1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
};
struct sock_fprog bpf = { .len = sizeof(prog)/sizeof(prog[0]), .filter = prog };

prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &bpf);   /* or seccomp(SECCOMP_SET_MODE_FILTER, 0, &bpf) */
```

**4. Filter return actions** (highest precedence first):

```text
SECCOMP_RET_KILL_PROCESS  kill whole process (core dump)
SECCOMP_RET_KILL_THREAD   kill calling thread        (alias SECCOMP_RET_KILL)
SECCOMP_RET_TRAP          deliver SIGSYS
SECCOMP_RET_ERRNO         skip syscall, return chosen errno
SECCOMP_RET_USER_NOTIF    hand off to a userspace supervisor (seccomp notify)
SECCOMP_RET_TRACE         notify an attached ptracer
SECCOMP_RET_LOG           run syscall, but log it
SECCOMP_RET_ALLOW         run syscall normally
```

??? example "libseccomp equivalent"
    `libseccomp` builds the same cBPF for you: `scmp_filter_ctx ctx =`
    `seccomp_init(SCMP_ACT_ERRNO(EPERM));` then `seccomp_rule_add(ctx,`
    `SCMP_ACT_ALLOW, SCMP_SYS(read), 0);` (repeat per syscall) and
    `seccomp_load(ctx);`. It also handles multi-arch and argument comparisons.

## Detection

Auditing: a `SECCOMP_RET_LOG` action (and the `SECCOMP_RET_KILL*` audit record)
emits kernel audit/`dmesg` entries naming the offending syscall, which is how
denied syscalls are observed. `/proc/<pid>/status` exposes the `Seccomp:` field
(0 disabled, 1 strict, 2 filter) and `SeccompFilters:` count.

## Mitigation

*(Residual risk / bypass.)* Seccomp narrows but does not seal the kernel:

- **Whatever syscalls the filter still allows remain exploitable.** A bug
  reachable through a permitted call (e.g. an allowed `ioctl` or `socket` path)
  is unaffected — seccomp is attack-surface reduction, not bug elimination.
- **Argument inspection is shallow.** cBPF cannot dereference pointer arguments
  (no following a user pointer to inspect a path or struct), so filtering on
  *pointed-to* data is impossible; this also enables TOCTOU games on argument
  memory. Number/ABI confusion is avoided only if the filter checks `arch`.
- A too-permissive policy that allows `bpf(2)`, `ptrace(2)`, or writable
  `/proc` paths can let an attacker reach
  BPF JIT spray or other kernel primitives anyway.
  Seccomp composes with — and does not replace — namespaces and LSMs.

## References

- *seccomp(2)* man page. — <https://man7.org/linux/man-pages/man2/seccomp.2.html>
- Kernel documentation. *Seccomp BPF (SECure COMPuting with filters).* —
  <https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html>
