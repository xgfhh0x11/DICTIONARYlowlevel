# ret2vdso

> Pivot execution into the kernel-provided vDSO page — an always-mapped, executable shared object — and mine it for ROP gadgets and syscall stubs to bypass NX and, in weakly-randomized configs, ASLR.

## Mechanism

!!! note
    The **vDSO** ("virtual dynamic shared object") is a small ELF the kernel maps
    into every userland process (visible as `[vdso]` in `/proc/<pid>/maps`) to
    accelerate calls like `gettimeofday`/`clock_gettime` without a full syscall.
    It is **executable** and contains real instruction sequences, so it is a
    legitimate source of ROP gadgets — including `syscall; ret` and register-load
    gadgets. The invariant that makes it useful: the vDSO is *always present* in
    the address space, and its base address is exported to the program on the
    stack via the ELF auxiliary vector entry **`AT_SYSINFO_EHDR`**. So if you can
    read the auxv (e.g. by leaking stack memory), you learn the vDSO base without
    needing the binary or libc — and on kernels built with `CONFIG_COMPAT_VDSO`,
    the vDSO sits at a *fixed* address, defeating ASLR for those gadgets outright.

This makes the vDSO attractive when the main binary and libc are gadget-poor: it
adds a known-located, executable code region containing syscall primitives.

## Walkthrough

**1. Locate the vDSO** in a running process:

```bash
grep vdso /proc/$(pgrep vuln)/maps
# f7ffc000-f7ffe000 r-xp 00000000 00:00 0    [vdso]
```

In gdb the same region is shown by `info proc mappings` (or pwndbg `vmmap`),
look for the `[vdso]` row.

**2. Dump the page** to a file so you can analyze it offline:

```bash
dd if=/proc/76/mem of=vdso bs=1 skip=$((0xf7ffc000)) count=$((0x2000))
```

**3. Mine gadgets** with ROPgadget — the syscall trampolines are the prize:

```bash
ROPgadget --binary vdso | grep 'int 0x80'
# ... : int 0x80
ROPgadget --binary vdso | grep ': syscall'
```

??? example "Real gadgets reported on a Fedora 20 vDSO (voidsecurity)"
    ```
    xor edx, edx ; mov QWORD PTR [rsi+0x8], rax ; ... mov eax, 0xe4 ; syscall
    pop rsi ; pop r15 ; pop rbp ; ret
    pop rdi ; pop rbp ; ret
    ```
    Chained, these load `rdi`/`rsi`, zero `rdx`, and reach a `syscall` — enough
    to stage `execve("/bin/sh", 0, 0)` while NX is on.

**4. Leak the base at runtime.** With a stack-relative leak (e.g. trigger a
`write` of stack memory), parse the auxv for `AT_SYSINFO_EHDR`; that value is the
live vDSO base. Add the static gadget offsets from step 3 to get runtime gadget
addresses, then chain them like any ROP payload (see
[return-oriented-programming](return-oriented-programming.md) and
[ret2syscall](ret2syscall.md)).

!!! warning
    The vDSO is small; gadget selection is limited. Historically the older
    **vsyscall** page lived at the fixed `0xffffffffff600000` and was directly
    abusable, but modern kernels *emulate* vsyscall so you can only invoke its
    ABI functions, not jump to a raw `syscall; ret` there. The vDSO remains the
    practical "always-mapped executable" target.

## Mitigation

- Full vDSO randomization (drop `CONFIG_COMPAT_VDSO` / legacy fixed mapping) so
  the page moves with [ASLR](../mitigation/address-space-layout-randomization.md)
  and an `AT_SYSINFO_EHDR` leak becomes a prerequisite.
- [Intel CET shadow stack](../mitigation/intel-cet-shadow-stack.md) and CFI break
  the `ret`-chaining regardless of where gadgets live.
- Seccomp filters restrict which syscalls a vDSO-staged `execve` can reach.

## References

- [Return to VDSO using ELF Auxiliary Vectors — voidsecurity](https://www.voidsecurity.in/2014/12/return-to-vdso-using-elf-auxiliary.html)
- [Ret2vDSO — HackTricks](https://book.hacktricks.xyz/binary-exploitation/rop-return-oriented-programing/ret2vdso)
