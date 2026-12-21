# create_elf_tables integer overflow (CVE-2018-14634)

> An integer overflow in the Linux kernel's `create_elf_tables()` ("Mutagen Astronomy") that inverts the exec stack-pointer math and corrupts a SUID process's initial stack to gain root.

## Mechanism

!!! note "The invariant that is broken"
    `create_elf_tables()` holds the item count
    `(argc + 1) + (envc + 1) + 1` in a **signed `int`**. Because
    `MAX_ARG_STRINGS` permits up to `0x7FFFFFFF` argument/env entries, the sum can
    exceed `INT_MAX` and go negative. That negative value flows into the
    stack-pointer rounding (`STACK_ROUND`), inverting the stack-pointer direction
    so `bprm->p` moves *upward* into the argv/envp string area instead of
    downward — corrupting the new process's initial stack during `exec` of a SUID
    binary, yielding root. (See
    [integer overflow to buffer overflow](../primitive/integer-overflow-to-buffer-overflow.md).)

## Walkthrough

Conceptual reproduction drawn from the Qualys advisory.

1. On a 64-bit system with > ~32 GB RAM, prepare an `exec` of a SUID-root binary.
2. Supply roughly `0x80000000` argument/environment pointers so
   `(argc+1)+(envc+1)+1` overflows `int` and becomes negative.
3. The negative `items` inverts the stack-pointer math in `create_elf_tables()`,
   redirecting `bprm->p` into higher-addressed argument/environment strings.
4. Lay out large (≈16 GB each) padding-string blocks interleaved with controlled
   single-byte values so the inverted pointer lands in attacker-controlled data.
5. Abuse `ld.so`'s handling of these clobbered strings so dangerous env vars
   (e.g. `LD_LIBRARY_PATH` / `LD_PRELOAD`) survive the SUID sanitization that
   should have stripped them.
6. Achieve code execution as root via library preloading in the privileged
   binary.

## Detection

- `exec` of SUID binaries with absurdly large argv/envp counts (near
  `MAX_ARG_STRINGS`) — a strong anomaly signal.
- Processes consuming very large memory (tens of GB) immediately before an
  `execve` of a setuid binary.
- `LD_PRELOAD` / `LD_LIBRARY_PATH` set in the environment of a SUID execution
  that nonetheless takes effect.
- auditd `execve` records with abnormal argument-count/size and a subsequent
  root shell.
- Kernel crashes / oopses around exec stack setup on vulnerable kernels.

## Mitigation

- Apply the vendor kernel update; the fix (commit `da029c11e6b1`, "exec: Limit
  arg stack to at most 75% of `_STK_LIM`") caps argument-stack size so the
  overflow cannot be reached.
- Only kernels with `b6a2fea39318` (Jul 2007) but lacking `da029c11e6b1`
  (Jul 2017) are exploitable — confirm your kernel includes the cap.
- Reduce attack surface by limiting / removing unnecessary SUID-root binaries.
- `RLIMIT_STACK` / argument-size limits and ASLR raise difficulty; ensure 64-bit
  kernels carry the arg-stack cap.

## References

- [Mutagen Astronomy (CVE-2018-14634) — Qualys advisory](https://www.qualys.com/2018/09/25/cve-2018-14634/mutagen-astronomy-integer-overflow-linux-create_elf_tables-cve-2018-14634.txt)
- [Full Disclosure: Integer overflow in Linux's create_elf_tables()](https://seclists.org/fulldisclosure/2018/Sep/54)
