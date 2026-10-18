# Strict kernel RWX (no W+X mappings)

> Enforces W^X in kernel space: text/rodata are mapped read-only, all data is mapped non-executable, so no kernel page is simultaneously writable and executable.

## Mechanism

`CONFIG_STRICT_KERNEL_RWX` and `CONFIG_STRICT_MODULE_RWX` make the kernel apply
distinct, minimal permissions to its own memory regions: kernel/module **text**
becomes read-only + executable (RO+X), **rodata** becomes read-only + non-exec,
and ordinary **data** becomes read-write + non-executable (RW+NX). The same
principle extends to module text/rodata and other executable regions (JIT pages,
etc.).

!!! note "Why it works"
    Code-injection and many code-reuse setups need a page that is both writable
    (to plant or rewrite instructions) and executable (to run them). The kernel
    documentation states the goal directly: *code is not writable, data is not
    executable, and read-only data is neither writable nor executable.* This is
    the **W^X** invariant ("write XOR execute") applied to ring 0: for every
    mapping, the W and X bits are never set together. If an attacker gains a
    kernel write primitive, RO+X text means they cannot patch existing code in
    place; RW+NX data means a buffer they *can* write cannot be branched into and
    executed. The protection is structural — it removes the *capability* rather
    than detecting a specific exploit — so it raises the bar for the entire class
    of "write kernel memory, then execute it" attacks, pushing adversaries toward
    pure ROP/JOP or page-table manipulation instead.

Permissions are installed via the architecture `set_memory_ro/_rw/_x/_nx` API
(for modules, the `module_enable_*` helpers in `kernel/module/strict_rwx.c`, e.g.
`module_enable_text_rox`). The kernel can verify the invariant at runtime through
its page-table dumper (`ptdump`), which performs a W+X mapping check.

## Walkthrough

Confirm the options are enabled:

```text
grep -E 'STRICT_(KERNEL|MODULE)_RWX' /boot/config-$(uname -r)
# CONFIG_STRICT_KERNEL_RWX=y
# CONFIG_STRICT_MODULE_RWX=y
```

On kernels that run the W+X self-check at boot, dmesg reports the result:

```text
dmesg | grep -i 'w+x'
# Checked W+X mappings: passed, no W+X pages found
```

??? example "Inspecting page-table permissions via ptdump"
    With `CONFIG_PTDUMP_DEBUGFS` (formerly `CONFIG_X86_PTDUMP` / arm equivalents)
    and debugfs mounted, the kernel exposes its page tables:

    ```text
    mount -t debugfs none /sys/kernel/debug   # if not already mounted
    cat /sys/kernel/debug/kernel_page_tables  # x86; arm64: kernel_page_tables
    ```

    Each region prints its flags. Healthy output shows text ranges as
    `ro ... x` and data ranges as `RW ... NX` — never a range that is both `RW`
    and executable. The runtime checker `ptdump_check_wx()` walks these tables
    and is what produces the "Checked W+X mappings" verdict.

!!! warning "Caveats"
    - Brief, controlled exceptions exist for self-modifying machinery —
      instruction alternatives, breakpoints, kprobes — where the kernel
      *temporarily* makes a page writable during the update and then restores the
      original permissions. These are narrow windows, not standing W+X mappings.
    - On most architectures these options are forced on and not user-selectable;
      the help text and defaults vary by arch.

## Detection

The boot-time `ptdump_check_wx()` verdict ("Checked W+X mappings: passed") and the
`/sys/kernel/debug/kernel_page_tables` dump are the canonical ways to confirm no
standing W+X kernel pages exist. A failure print lists the offending ranges.

## Mitigation

Residual risk / how it is bypassed:

- Strict RWX does **not** stop code-reuse: ROP/JOP against the RO+X text still
  works, motivating CFI and shadow stacks.
- An attacker who can edit **page tables** can re-mark a writable page executable,
  bypassing the policy from below — see the kernel
  set-memory-x page-table attack
  and JIT-region abuse such as bpf-jit-spray.
- It is one layer of defense-in-depth alongside data-execution prevention
  ([no-execute-data-execution-prevention.md](no-execute-data-execution-prevention.md)),
  the grsecurity/PaX ancestor
  ([pax-kernexec.md](pax-kernexec.md)),
  post-init read-only data
  ([read-only-after-init.md](read-only-after-init.md)), and
  module-loading integrity
  ([module-signature-enforcement.md](module-signature-enforcement.md)).

## References

- Linux kernel docs, "Kernel Self-Protection" (Executable Memory —
  `CONFIG_STRICT_KERNEL_RWX` / `CONFIG_STRICT_MODULE_RWX`):
  https://docs.kernel.org/security/self-protection.html
- Linux Kernel Driver DataBase, `CONFIG_STRICT_KERNEL_RWX`:
  https://cateee.net/lkddb/web-lkddb/STRICT_KERNEL_RWX.html
- Linux Kernel Driver DataBase, `CONFIG_STRICT_MODULE_RWX`:
  https://cateee.net/lkddb/web-lkddb/STRICT_MODULE_RWX.html
