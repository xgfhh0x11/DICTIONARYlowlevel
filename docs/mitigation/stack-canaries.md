# Stack canaries (kernel stack protector)
> A random guard value placed between local buffers and the saved return address, checked on return, to detect linear stack buffer overflows in userland and kernel.

## Mechanism

!!! note "Invariant: the return address is preceded by a secret value that any linear overflow must clobber"
    A **stack canary** (a.k.a. stack cookie) is a compiler-inserted random integer placed on the stack *after* the saved return pointer/frame data and *before* the local buffers. As LWN describes it: the canary "is then checked before the function returns; if it has changed, the program will abort."

    The invariant: to reach and overwrite the saved return address via a contiguous (linear) stack write — the classic stack buffer overflow — an attacker must first overwrite the canary. "Since the value of the canary is unknown to the attacker, it cannot be replaced," so the corruption is detected in the function epilogue and the program is aborted (a kernel panic in the kernel case) before the poisoned return address is ever used.

    This is a *detection-and-abort* defense for linear overflows; it converts a control-flow hijack into a denial-of-service (crash). It does **not** stop non-contiguous writes, writes that don't cross the canary, or info-leaks of the canary value itself.

## Walkthrough

The compiler emits prologue/epilogue instrumentation:

```c
// conceptual prologue
canary = __stack_chk_guard;   // load secret (per-boot/per-process)
*(frame_canary_slot) = canary;

// ... function body, including the vulnerable local buffer ...

// conceptual epilogue
if (*(frame_canary_slot) != __stack_chk_guard)
    __stack_chk_fail();        // abort: SIGABRT / kernel panic
```

**Coverage is selectable** via GCC/Clang flags (and the kernel mirrors these in CONFIG):

- `-fstack-protector` (`CONFIG_CC_STACKPROTECTOR_REGULAR`): protects functions with an 8-byte-or-larger character array. On an x86 kernel build, ~3% of functions, ~0.3% size growth.
- `-fstack-protector-strong` (`CONFIG_CC_STACKPROTECTOR_STRONG`): broader — any local array (any type/length, including arrays in structs/unions), functions taking the address of a local, or using local register variables. ~20% of kernel functions, ~2% size growth — the typical hardened default.
- `-fstack-protector-all`: every function; high overhead, rarely used.

On Windows/MSVC the equivalent is `/GS` (see `gs-stack-cookie`). The Linux kernel exposes `CONFIG_STACKPROTECTOR` / `CONFIG_STACKPROTECTOR_STRONG`; the guard value lives in `__stack_chk_guard` and failures route to `__stack_chk_fail`.

??? example "How an attacker defeats it (and what canaries don't cover)"
    - **Leak the canary** (`stack-canary-leak`, `format-string-canary-leak`): disclose the secret, then include the correct value in the overflow so the check passes.
    - **Brute force** where the value is re-derived per fork without re-randomization (`byte-by-byte-canary-brute-force`): guess one byte at a time against a forking server.
    - **Overwrite-before-canary** structures: corrupt sensitive locals or a saved frame pointer that sit *between* the buffer and the canary, or use a write primitive that jumps over the canary entirely (`structures-before-canary-overwrite`).
    - **Master/TLS canary overwrite**: corrupt the master copy the per-frame canary is compared against (`master-tls-canary-overwrite`).

## Detection

!!! warning "Confirm the protection is compiled in, and watch for its abort signal"
    - **Build verification (userland):** check that binaries reference `__stack_chk_fail` / `__stack_chk_guard` (e.g., symbol/relocation inspection) or carry the `GS` instrumentation on Windows. Hardening checkers like `checksec`, `hardening-check`, and distro `annobin`/`abi` tooling report whether stack-protector was used and at what coverage.
    - **Kernel verification:** confirm `CONFIG_STACKPROTECTOR_STRONG=y` in the running kernel config (`/proc/config.gz` or `/boot/config-*`).
    - **Runtime signal:** a triggered canary produces a distinctive abort — userland `*** stack smashing detected ***` to stderr and `SIGABRT`; the kernel emits a `Kernel stack is corrupted`/stack-protector panic. EDR/crash telemetry catching these from a network-facing service is a strong exploitation-attempt indicator, not just a generic crash.
    - **Core/coredump analysis:** repeated aborts in the same function epilogue point at an overflow being probed.

## Mitigation

!!! note "Enablement, hardening, and caveats"
    - **Enable broadly:** build userland with `-fstack-protector-strong` (most modern distros default to this); set `CONFIG_STACKPROTECTOR_STRONG=y` for kernels; enable `/GS` on MSVC builds.
    - **Combine, don't rely solely:** canaries only detect *linear* overflows of *return-address-bearing* frames and only at function return. Layer with shadow stacks / backward-edge CFI, `safestack`, ASLR, guard pages, and (where available) hardware tagging (`memory-tagging-extension`) which catches the corruption spatially rather than at epilogue time.
    - **Reduce leak/brute-force exposure:** ensure the guard is high-entropy and re-randomized appropriately (per-boot for kernel, per-exec for userland); harden against info-leaks (`stack-canary-leak`) since a leaked canary fully bypasses the check.
    - **Known bypass caveats:** see the Walkthrough — leak, brute force across forks, write-past-canary, and corruption of intervening locals all defeat canaries while leaving them "enabled." Treat the canary as one layer, not the boundary.

## References

- ["Strong" stack protection for GCC — LWN.net](https://lwn.net/Articles/584225/)
- [-fstack-protector-strong — outflux.net (Kees Cook)](https://outflux.net/blog/archives/2014/01/27/fstack-protector-strong/)
- [CONFIG_STACKPROTECTOR — Linux Kernel Driver DataBase](https://cateee.net/lkddb/web-lkddb/STACKPROTECTOR.html)
