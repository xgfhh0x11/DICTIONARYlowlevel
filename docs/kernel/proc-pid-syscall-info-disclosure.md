# /proc/pid/syscall info disclosure (CVE-2020-28588)

> A 32-bit type-conversion bug in `proc_pid_syscall()` leaks ~24 bytes of uninitialized kernel stack through `/proc/<pid>/syscall`, usable for a KASLR bypass.

## Mechanism

!!! note "Why the leak happens: a long/u64 width mismatch"
    `/proc/<pid>/syscall` is meant to report the syscall number and its
    arguments for a (stopped or running) task. The handler in
    `fs/proc/base.c` fills a fixed array and then formats it with a
    `%llx`-based format string.

    The invariant that is violated is an **agreement on element width**
    between the producer and the consumer of the argument array:

    - The architecture helper `syscall_get_arguments()` is handed a
      destination typed `unsigned long *args`. On a 32-bit kernel
      `sizeof(unsigned long) == 4`, so the helper writes **6 × 4 = 24
      bytes**.
    - The buffer it writes into is declared `__u64 args[6]` — i.e. **48
      bytes** — and the format string consumes it as six `%llx`
      (8-byte) fields.

    The producer fills the lower half (24 bytes); the upper 24 bytes are
    left **uninitialized**. Because the buffer lives on the kernel
    stack, those 24 bytes are whatever the previous stack frame left
    behind — frequently saved kernel pointers and return addresses. The
    `%llx` formatter dutifully prints all 48 bytes, exporting the stale
    half to an unprivileged reader.

    This is a classic **CWE-681 (incorrect conversion between numeric
    types)**: the code assumed `unsigned long` and `__u64` were
    interchangeable, which only holds on 64-bit (`LP64`) targets. On
    32-bit ARM/i386 (`ILP32`) the assumption breaks and the partial fill
    turns into a stack infoleak. KASLR is defeated because the leaked
    stale pointers are absolute kernel `.text`/stack addresses.

## Walkthrough

The bug was introduced in v5.1-rc4 (commit
`631b7abacd02b88f4b0795c08b54ad4fc3e7c7c0`) and reaches through to
v5.10-rc4. It only manifests on 32-bit builds (the original report used a
32-bit ARM device, Azure Sphere with kernel `5.4.66-mt3620`).

### 1. Read the file directly

On a vulnerable 32-bit kernel, simply reading the file dumps the
argument array including the stale tail:

```bash
# 32-bit ARM/i386 target
cat /proc/self/syscall
```

Expected shape of the output — a syscall number followed by six 64-bit
arg fields, a stack pointer and a program counter:

```
3 0x3 0x... 0x... 0xc0201900 0xc0009d84 ... 0xbef...  0xc0...
        ^---- args[0..5]; the high halves of args[3..5] are stale ----^
```

The `0xc0xxxxxx` values fall inside the 32-bit ARM kernel `.text`/stack
window — exactly the absolute addresses needed to undo KASLR.

### 2. Sample repeatedly to harvest pointers

Because the stale bytes come from whatever last used that stack region,
hammering the read while perturbing the stack surfaces different leaked
values:

```bash
# Optional: pin userland layout so only kernel noise varies
echo 0 > /proc/sys/kernel/randomize_va_space

# Re-read while churning the kernel stack with cheap syscalls
while true; do cat /proc/self/syscall; done | uniq
while true; do free &>/dev/null; done   # in another shell, stir the stack
```

Distinct kernel addresses appear across iterations; collecting them and
masking to the kernel base alignment yields the KASLR slide.

### 3. Outcome

A purely local, unprivileged read primitive that exposes kernel stack
contents (kernel-text and stack pointers). It is an **information
disclosure**, not a write — it is typically chained as the leak stage of
a larger exploit to defeat KASLR before a memory-corruption primitive is
fired. See the broader pattern in
[information disclosure / memory disclosure](../primitive/information-leak-memory-disclosure.md)
and the related leak-to-kernel-pointer technique
[stack infoleak to kernel pointer leak](stack-infoleak-to-kernel-pointer-leak.md).

## Detection

- A stable 32-bit deployment has no legitimate reason for processes to
  repeatedly poll `/proc/<pid>/syscall`; tight read loops on that node
  are anomalous.
- The leaked high halves are non-zero on a vulnerable kernel and zero
  on a patched one, which is itself a cheap on-host vulnerability check.

## Mitigation

- Apply the upstream fix, which makes the argument buffer/copy widths
  agree so no uninitialized bytes are emitted.
- Tighten access to procfs (`hidepid=2`) so other users' `syscall`
  nodes are not world-readable.
- The bug is **32-bit only**; 64-bit (`LP64`) kernels where
  `sizeof(unsigned long) == sizeof(__u64)` are not affected.

## References

- [TALOS-2020-1211 — Linux Kernel /proc/pid/syscall information disclosure](https://talosintelligence.com/vulnerability_reports/TALOS-2020-1211)
- [CVE-2020-28588 — NVD / cvedetails](https://www.cvedetails.com/cve/CVE-2020-28588/)
- [Ubuntu security tracker: CVE-2020-28588](https://ubuntu.com/security/CVE-2020-28588)
