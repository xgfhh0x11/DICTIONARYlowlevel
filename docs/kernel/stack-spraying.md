# Stack spraying

> Run a controlled "spray" syscall first to deposit attacker-chosen bytes at the exact kernel-stack offset a victim syscall will later read uninitialized — turning a benign use-before-initialization bug into a controlled value or fake-object pointer.

## Mechanism

!!! note
    The kernel allocates a small per-thread stack (typically 8–16 KiB) that is **reused**
    across syscalls and is **not** zeroed on entry by default. When a syscall reads a stack
    variable before initializing it (use-before-initialization / UBI), it reads whatever a
    *previous* syscall left at that stack offset. Targeted stack spraying runs a controlled
    spray syscall first that deposits attacker-chosen bytes at the precise stack offset the
    victim will later read uninitialized. The NDSS 2017 paper (Lu, Walter, Pfaff, Nürnberger,
    Lee, Backes) formalizes two methods: **deterministic stack spraying**, which combines
    tailored symbolic execution with guided fuzzing to find syscall inputs that leave
    attacker-controlled data at a specific stack depth; and **exhaustive memory spraying**,
    which blankets a large contiguous stack region. The combined approach can "reliably control
    more than 91% of the Linux kernel stack" — enough to convert UBI bugs into privilege
    escalation.

## Walkthrough

1. Identify a victim syscall with a UBI read of a stack value at a known frame offset (e.g. an
   uninitialized pointer or length later used in a copy/dispatch).
2. Choose a **spray** syscall whose call graph reaches the same or deeper stack depth and
   writes attacker-controlled bytes there. Classic primitives that copy large controlled
   buffers onto the kernel stack include syscalls that marshal `struct iovec` arrays and
   ancillary/control-message (`msg_control`) buffers — commonly `sendmmsg`/`sendmsg` and the
   `writev`/`readv` family. The paper's contribution is *automatically discovering* such spray
   inputs rather than hand-picking one.
3. Invoke the spray syscall immediately before the victim syscall, with as few intervening
   operations as possible — the stack is volatile and any intervening call can clobber the
   planted bytes.
4. The victim then reads the planted value as if initialized: a controlled pointer/value (info
   leak of a kernel pointer, or a fake-object pointer planted at the target offset).

!!! warning
    The technique is timing-sensitive: a single deep function call between spray and victim can
    overwrite the planted region, so the two syscalls are issued back-to-back.

## Mitigation

Compiler-enforced auto-initialization defeats this class directly:
`CONFIG_INIT_STACK_ALL_ZERO` / `CONFIG_INIT_STACK_ALL_PATTERN`
(GCC/Clang `-ftrivial-auto-var-init=zero|pattern`), plus structleak and stackleak
(`CONFIG_GCC_PLUGIN_STACKLEAK`, which poisons the stack on syscall return).

## References

- [Unleashing Use-Before-Initialization Vulnerabilities in the Linux Kernel Using Targeted Stack Spraying (NDSS 2017)](https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/unleashing-use-initialization-vulnerabilities-linux-kernel-using-targeted-stack-spraying/)
- [Targeted Stack Spraying — full paper PDF (Lu et al.)](https://www-users.cse.umn.edu/~kjlu/papers/tss.pdf)
