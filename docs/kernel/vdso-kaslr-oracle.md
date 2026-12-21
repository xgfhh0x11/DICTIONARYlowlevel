# VDSO KASLR oracle

> The vDSO sits at a fixed offset inside the kernel image, so leaking its runtime address — or speculatively probing for it — derandomizes the kernel base.

## Mechanism

!!! note "Why it works"
    The **vDSO** ("virtual dynamic shared object") is a small kernel-provided
    shared object mapped into every userspace process to serve fast syscalls like
    `clock_gettime()` without a kernel crossing. Its code page (`vdso`, from
    `vdso_start`) and data page (`vvar`, from `vdso_data`) are emitted as part of
    the kernel image, so **`vdso_start` lives at a constant offset within kernel
    TEXT**.

    KASLR randomizes the kernel TEXT base each boot but does **not** independently
    randomize the vDSO relative to it. Therefore, once you know the runtime address
    of `vdso_start`, the kernel base falls out by subtraction:

    ```text
    kernel_base = runtime_vdso_start - compile_time_vdso_offset
    ```

    The invariant abused: *a known kernel-image symbol (the vDSO) keeps a fixed
    displacement from the randomized base, so any address oracle for it is an
    oracle for KASLR.* The older **vsyscall** page is even weaker — it is at a
    *fixed* virtual address (`0xffffffffff600000`) and so leaks nothing about
    KASLR by itself, but historically provided a stable execute target.

## Walkthrough

!!! warning "Authorized testing only"
    Run on a kernel/VM you own. The direct route below leaks only the *userspace*
    vDSO address; turning that into the kernel base requires the per-build vDSO
    offset for that exact kernel.

**1. Find the per-process vDSO mapping (direct route).** The dynamic loader
exposes the vDSO base in the aux vector and `/proc/self/maps`:

```c
#include <sys/auxv.h>
unsigned long vdso = getauxval(AT_SYSINFO_EHDR);   // userspace vDSO base
printf("vDSO @ %lx\n", vdso);
```

```sh
$ cat /proc/self/maps | grep -E 'vdso|vvar'
7ffff7fc1000-7ffff7fc3000 r-xp ... [vdso]
7ffff7fbd000-7ffff7fc1000 r--p ... [vvar]
```

!!! note "What this does and does not give you"
    `AT_SYSINFO_EHDR` is the *userspace* mapping of the vDSO — randomized by user
    ASLR, not a direct kernel-base leak. The kernel-KASLR oracle is the *kernel*
    address of `vdso_start`. You obtain that when some bug or side channel reveals
    a kernel pointer into the vDSO/vvar region; then apply the subtraction above.

**2. Speculative / side-channel oracle (the "oracle" proper).** When a leak is
not directly available, the vDSO's shared physical page makes a good
**Flush+Reload** target for a speculative KASLR probe. A syscall whose bounds
check can be bypassed speculatively is fed guessed kernel addresses; a correct
guess speculatively touches the vDSO page and primes the cache:

```text
for guess in candidate_kernel_bases:
    flush(vdso_shared_line)
    trigger_syscall_with_speculative_access(guess)   # mistrained branch
    t = time_reload(vdso_shared_line)
    if t < CACHE_HIT_THRESHOLD:
        kernel_base = guess                           # correct guess cached it
```

**Expected effect (from the published PoC on a Pixel 3a):** correct guesses show
a sharply lower reload time (deltas ~156–313 cycles) while wrong guesses show no
consistent signal; full derandomization completed in ~3.31 s.

**3. Use the recovered base.** Add known symbol offsets (`commit_creds`,
`modprobe_path`, etc.) to `kernel_base` to defeat KASLR for the rest of the chain.

## Detection

- Tight loops over `clock_gettime`/vDSO-adjacent syscalls combined with
  `rdtsc`-style timing and cache flushes are a behavioral signature of a
  speculative KASLR probe.
- Direct kernel-pointer leaks into the vDSO/vvar range in logs or info-leak sinks.

## Mitigation

- **Independently randomize the vDSO** from kernel TEXT so the fixed-offset
  relationship no longer yields the kernel base (the fix proposed in the
  Longterm writeup).
- Keep **vsyscall** emulated or disabled (`vsyscall=none`) to remove the legacy
  fixed-address execute target.
- General KASLR-side-channel hardening: KPTI separates user/kernel page tables and
  blunts several speculative oracles; disable unprivileged timing/`rdtsc` where
  feasible.

## References

- Longterm Security — *VDSO As A Potential KASLR Oracle* —
  <https://www.longterm.io/vdso_sidechannel.html>
