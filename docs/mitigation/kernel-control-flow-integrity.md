# Kernel Control-Flow Integrity (kCFI)

> Compiler-enforced forward-edge CFI for the Linux kernel: every indirect call checks a type-id hash stored before the target, so a corrupted function pointer can only reach functions of the matching prototype.

## Mechanism

!!! note "Why it works"
    A huge class of kernel exploits overwrites a stored function pointer (an ops
    struct, a timer callback, a workqueue handler) and waits for the kernel to
    call it, transferring control to a gadget or to `commit_creds`. The hardware
    permits any pointer-sized value to be called, so the only thing standing
    between a corrupted pointer and arbitrary execution is *nothing*.

    kCFI (`CONFIG_CFI_CLANG`, Clang's `-fsanitize=kcfi`) installs a forward-edge
    invariant: *an indirect call may only land on a function whose prototype
    matches the call site's static type.* The compiler computes a hash of each
    function's type signature and emits it as a **preamble** immediately before
    the function's entry. At every indirect call site it emits a check that reads
    the word in front of the target and compares it to the expected type id; on
    mismatch the kernel reports a CFI failure rather than calling. This shrinks an
    attacker's reachable set from "any address" to "functions with exactly the
    right prototype," neutering the typical "overwrite pointer → jump to gadget"
    step.

    kCFI is the **low-level successor** to the older LTO/jump-table CFI: unlike
    `-fsanitize=cfi-icall` it does not require `-flto`, does not rewrite function
    pointers into jump-table references, and never breaks function-address
    equality — properties the kernel depends on. It is forward-edge only
    (indirect calls); backward edges (returns) need a separate mechanism such as
    a shadow stack or hardware Intel CET indirect branch tracking.

## Walkthrough

**1. Confirm kCFI is compiled in.** It requires a Clang-built kernel:

```text
$ grep CONFIG_CFI_CLANG /boot/config-$(uname -r)
CONFIG_CFI_CLANG=y
$ grep CONFIG_CFI_PERMISSIVE /boot/config-$(uname -r)
# CONFIG_CFI_PERMISSIVE is not set
```

**2. What the compiler emits.** Each indirect-callable function carries its type
hash just before its entry; each indirect call checks it:

```text
# preamble before the target (conceptual, x86-64):
        movl    $0x12345678, %eax        # type id for this prototype
__cfi_some_handler:
        nop ...
some_handler:                            # real entry
        ...

# at the indirect call site, before `call *%rax`:
        cmpl    $0x12345678, -4(%rax)    # check word in front of target
        jne     .Lcfi_fail               # mismatch -> __cfi_slowpath / report
        call    *%rax
```

**3. Behavior on a violation.** When an indirect call reaches an
incompatible-type target, the kernel prints a warning naming the called function
and the stack trace, then (in enforcing mode) treats it as a fatal CFI failure:

```text
$ dmesg | grep -i cfi
[ 12.84] CFI failure at some_caller+0x4e/0x90 (target: bad_handler+0x0/0x40; expected type: 0x12345678)
```

??? example "Permissive mode for debugging type mismatches"
    `CONFIG_CFI_PERMISSIVE=y` downgrades violations to warnings instead of a
    panic, so legitimate prototype mismatches can be found and fixed. It is
    explicitly **not** for production — it disables the actual protection.
    ```text
    $ grep CONFIG_CFI_PERMISSIVE /boot/config-$(uname -r)
    CONFIG_CFI_PERMISSIVE=y
    ```

!!! warning "Forward edge only, and only for matching prototypes"
    kCFI does not protect return addresses, does not stop data-only attacks, and
    cannot distinguish two functions sharing the same prototype hash — an
    attacker who finds a same-type target still reaches it. It also requires the
    whole kernel (and modules) to be built with a compatible Clang.

## Detection

`CONFIG_CFI_CLANG=y` in the running config, a Clang-built kernel
(`cat /proc/version`), and `CFI failure` lines in `dmesg` (which also signal
either an exploit attempt or a genuine type bug) indicate kCFI is active.

## Mitigation

(*Residual risk / bypass.*) Adversaries pivot to same-prototype call targets,
to data-only / non-control attacks, or to backward-edge (return) corruption that
kCFI ignores. Hardware refinements narrow the gap:
[fineibt](fineibt.md) fuses kCFI with Intel CET
endbranch landing pads, and a shadow call stack / CET shadow stacks cover the
return edge. kCFI supersedes the
LTO jump-table scheme [clang-cfi](clang-cfi.md).

## References

- Android Open Source Project. *Control flow integrity in the kernel (KCFI).* — <https://source.android.com/docs/security/test/kcfi>
- Clang documentation. *Control Flow Integrity (`-fsanitize=kcfi`, `-fsanitize=cfi-icall`).* — <https://clang.llvm.org/docs/ControlFlowIntegrity.html>
- LWN.net. *Control-flow integrity for the kernel.* — <https://lwn.net/Articles/810077/>
