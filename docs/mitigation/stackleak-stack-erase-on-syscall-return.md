# STACKLEAK stack erase on syscall return

> A GCC-plugin hardening (ported from grsecurity/PaX) that poisons the used part of the kernel stack on every return to userspace, killing uninitialized-stack infoleaks and shrinking the lifetime of sensitive stack data.

## Mechanism

STACKLEAK is the Linux `CONFIG_GCC_PLUGIN_STACKLEAK` feature, today gated by
`CONFIG_KSTACK_ERASE` ("clear stack on a syscall return"). A GCC plugin
instruments the kernel; at the end of each syscall, before returning to user
space, the kernel overwrites the portion of the kernel stack that the syscall
actually touched with a poison value.

!!! note "Why it works"
    Kernel stack frames are not zeroed on entry, so a function that reads an
    uninitialized local — or a `copy_to_user()` of a partially-filled struct — can
    leak whatever a *previous, deeper* call chain left on the stack: pointers
    (defeating KASLR), credentials, or other secrets. STACKLEAK breaks the
    precondition such leaks rely on, *stale attacker-useful data persisting on the
    stack across calls*. After each syscall the used region is set to the constant
    `STACKLEAK_POISON` (`-0xBEEF`), so a later uninitialized read sees a known,
    non-secret, non-pointer-ish constant instead of residual data. It also
    shortens the *temporal* window: even within one syscall the deepest prior
    usage has been wiped. Because only the *used* part of the stack is cleared —
    tracked via a constantly-updated `lowest_stack` water-mark — the cost scales
    with stack depth, not with call complexity, which is why it is cheap. The
    same instrumentation adds a runtime kernel-stack-depth/overflow check.

## Walkthrough

Enable in the kernel config:

```text
CONFIG_KSTACK_ERASE=y          # (historically CONFIG_GCC_PLUGIN_STACKLEAK=y)
CONFIG_GCC_PLUGIN_STACKLEAK=y  # GCC plugin that does the instrumentation
CONFIG_STACKLEAK_METRICS=y     # optional: expose metrics
CONFIG_STACKLEAK_RUNTIME_DISABLE=y  # optional: allow runtime toggle
```

Core runtime pieces (from `kernel/stackleak.c`, later `kernel/kstack_erase.c`):

```text
STACKLEAK_POISON          = -0xBEEF   # value written into the used stack region
current->lowest_stack                 # per-task water-mark of deepest stack use
stackleak_track_stack()               # plugin-inserted; updates lowest_stack
stackleak_erase()                     # runs before return-to-user; poisons stack
```

Toggle at runtime (when built with the runtime-disable option):

```text
# boot parameter
stack_erasing=off

# sysctl
sysctl kernel.stack_erasing        # 1 = erasing on, 0 = off
```

??? example "Conceptual flow per syscall"
    ```text
    syscall entry
      └─ deep call chain runs; stackleak_track_stack() keeps lowest_stack
         pointing at the deepest byte touched
    syscall exit (return to user)
      └─ stackleak_erase():
           from current stack pointer down to lowest_stack,
           write STACKLEAK_POISON over every byte
      └─ lowest_stack reset for next syscall
    A subsequent syscall that reads an uninitialized local now reads
    0x...BEEF instead of a leftover kernel pointer or secret.
    ```

!!! warning "Caveats"
    - STACKLEAK requires the matching GCC plugin; it is a GCC-only feature
      (Clang uses different mechanisms such as `-ftrivial-auto-var-init`).
    - It poisons on syscall *return*, so data is live for the duration of the
      syscall that produced it — it reduces, not eliminates, the exposure window.
    - It does not initialize variables *before* first use within a function; for
      that, pair it with stack auto-init (see Mitigation).

## Detection

Verify the feature is compiled in and active:

```text
grep -E 'KSTACK_ERASE|GCC_PLUGIN_STACKLEAK' /boot/config-$(uname -r)
sysctl kernel.stack_erasing          # 1 when erasing is enabled
```

The in-tree self-test (`lkdtm` STACKLEAK_ERASING / the STACKLEAK test driver)
exercises the poison-and-erase path to confirm the stack is actually wiped.

## Mitigation

Residual risk and how attackers cope:

- Data leaked *during* the producing syscall (before the erase runs) is still
  reachable; STACKLEAK targets cross-syscall stale data, not same-syscall leaks.
- It does not stop logic that copies an *explicitly* but wrongly initialized
  field to userspace.
- For complete coverage, combine with compiler stack auto-initialization
  ([stack-variable-auto-init.md](stack-variable-auto-init.md)) and the
  structure-init plugin ([structleak-structure-auto-init.md](structleak-structure-auto-init.md)),
  plus copy-boundary hardening
  ([hardened-usercopy.md](hardened-usercopy.md)). Pointer leaks it prevents also
  protect [kernel-address-space-layout-randomization.md](kernel-address-space-layout-randomization.md).

## References

- Linux kernel docs, "Kernel Self-Protection" (Memory poisoning —
  `CONFIG_KSTACK_ERASE`): https://docs.kernel.org/security/self-protection.html
- LWN, "Introduce the STACKLEAK feature and a test for it":
  https://lwn.net/Articles/735584/
- LWN, "gcc-plugins: Add stackleak feature erasing the kernel stack at the end of
  syscalls": https://lwn.net/Articles/725287/
