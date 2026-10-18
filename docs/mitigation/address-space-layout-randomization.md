# Address Space Layout Randomization

> Randomize the base of the stack, mmap region (shared libraries/VDSO), heap, and PIE executable so an attacker cannot hard-code the address of code or data.

## Mechanism

!!! note "Why it works"
    Classic exploitation needs an *absolute* address: where `system()` lives, the
    address of a stack buffer to jump to, a writable function pointer. ASLR breaks
    the precondition by making those addresses **unknown at exploit-development
    time** — the loader picks a fresh random base for each randomized region every
    `execve()`.

    On Linux the policy is a single knob,
    `/proc/sys/kernel/randomize_va_space`, with three levels (exact wording from
    the kernel sysctl docs):

    - **0** — randomization off (also forced by the `norandmaps` boot parameter).
    - **1** — randomize the **mmap base, stack, and VDSO page**. Shared libraries
      therefore load at random addresses, and for a PIE-linked binary the code
      start is randomized too.
    - **2** — additionally randomize the **heap (brk)**. This is the default when
      `CONFIG_COMPAT_BRK` is disabled.

    The invariant: *the attacker must learn (leak or brute-force) a runtime
    address before any absolute reference is usable.* ASLR is therefore only as
    strong as its entropy and its weakest non-randomized region — a single
    pointer leak collapses it.

## Walkthrough

**1. Read the current policy and observe randomized maps.**

```text
$ cat /proc/sys/kernel/randomize_va_space
2

$ cat /proc/self/maps | grep -E 'stack|libc'
7ffced1a3000-7ffced1c4000 rw-p ... [stack]
7f3b2c4a0000-7f3b2c4c8000 r--p ... /usr/lib/x86_64-linux-gnu/libc.so.6

$ cat /proc/self/maps | grep -E 'stack|libc'   # run again
7ffe1b8e2000-7ffe1b903000 rw-p ... [stack]      # different base
7f9d04e00000-7f9d04e28000 r--p ... /usr/lib/x86_64-linux-gnu/libc.so.6
```

The library and stack bases change between invocations.

**2. Disable it for a single command (debugging your own targets).**

```text
$ setarch -R /bin/cat /proc/self/maps    # -R, --addr-no-randomize -> ADDR_NO_RANDOMIZE
# or globally:
# echo 0 > /proc/sys/kernel/randomize_va_space
```

With `-R`, repeated runs produce identical maps.

!!! warning "ASLR is per-`execve`, not per-`fork`"
    A `fork()`ed child inherits the parent's already-chosen layout. A forking
    network daemon hands every connection the *same* randomized base — the
    precondition that ASLR brute force and
    canary brute force rely on.

## Mitigation

(*Residual risk / bypass.*) ASLR fails to a single information leak, to
brute force on low-entropy 32-bit systems, to non-PIE binaries (fixed `.text`),
and to microarchitectural derandomization such as AnC and
prefetch-timing attacks that recover
address bits without a software leak.

## References

- Linux kernel. *sysctl/kernel.txt — randomize_va_space.* —
  <https://www.kernel.org/doc/Documentation/sysctl/kernel.txt>
- Ubuntu. *Address Space Layout Randomization (ASLR).* —
  <https://documentation.ubuntu.com/security/security-features/process-memory/aslr/>
- man7. *setarch(8).* — <https://man7.org/linux/man-pages/man8/setarch.8.html>
