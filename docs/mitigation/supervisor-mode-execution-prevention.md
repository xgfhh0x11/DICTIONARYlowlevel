# Supervisor Mode Execution Prevention

> Intel CPU feature (CR4.SMEP, bit 20) that page-faults whenever ring-0 *fetches an instruction* from a user-mapped page, killing the classic ret2usr escalation.

## Mechanism

!!! note "Why it works"
    When `CR4.SMEP = 1` (bit 20), the CPU treats any instruction fetch by
    supervisor code (CPL < 3) from a page marked user-accessible (U=1) as a
    fault. A kernel-mode exploit that hijacks control flow and points RIP at a
    userland buffer — the canonical
    ret2usr technique, where the attacker stages
    `commit_creds(prepare_kernel_cred(0))` shellcode in their own easily-mapped,
    writable, RWX userspace — can no longer execute that code: the first
    instruction fetch faults. SMEP thus removes the cheapest place to host a
    kernel payload.

The invariant: *the kernel never executes instructions from user pages.* SMEP
enforces it in hardware on every fetch, so an attacker must either redirect
control flow to *kernel* code (ROP) or first turn SMEP off.

## Walkthrough

Check support on Linux:

```bash
grep -o '\bsmep\b' /proc/cpuinfo | head -1
# smep        (present => CPU enforces SMEP; Intel, since 2011 / Ivy Bridge)
```

With SMEP on, a control-flow hijack that lands in userland faults immediately:

```text
ring-0 RIP -> 0x00007fff_user_shellcode   ; U=1 page
                -> #PF (SMEP violation): instruction fetch from user page
```

??? example "Pre-5.1 disable-via-CR4 bypass"
    Before CR4 pinning, exploits called `native_write_cr4()` with bits 20/21
    cleared, using a `pop rdi ; ret` gadget and a CR4 value such as `0x6f0`:

    ```text
    pop rdi ; ret        -> 0x6f0          ; CR4 with SMEP(20)/SMAP(21) cleared
    mov cr4, rdi ; ret   (native_write_cr4)
    ret                  -> userspace escalation stub
    ```

    Linux 5.1+ *pins* the sensitive CR4 bits read-only-after-init, so this write
    becomes a no-op and trips `WARN_ONCE`. See
    Disable SMEP via CR4 ROP.

!!! warning "SMEP stops execution, not data"
    SMEP says nothing about *reading/writing* user pages — that is
    [SMAP](supervisor-mode-access-prevention.md)'s job. A pure data-only ROP
    chain that never executes user pages is unaffected by SMEP.

## Detection

A SMEP violation appears as a page fault whose faulting RIP is a user-mode
address taken from ring 0; the kernel oops shows an instruction-fetch fault on a
user page.

## Mitigation

SMEP is a *defense*; its residual / bypass surface:

- **Disable the CR4 bit** — pre-pinning
  CR4 ROP; neutralized by CR4 pinning.
- **ret2dir / kernel-resident payload** — execute code from a *kernel* alias of
  attacker-controlled memory (the physmap direct map) instead of a user page,
  so SMEP never sees a user fetch. Related:
  SMAP bypass via kernel-resident payload.
- **set_memory_x page-table attack** — flip a kernel page executable, see
  set_memory_x page-table attack.
- **BPF JIT spray** — emit attacker-influenced bytes into an executable *kernel*
  JIT page, see BPF JIT spray.
- **Pure kernel ROP** — never execute user pages at all; chain
  `prepare_kernel_cred`/`commit_creds` from kernel `.text`.

Pairs with [SMAP](supervisor-mode-access-prevention.md); PaX shipped the
equivalent earlier as [KERNEXEC](pax-kernexec.md).

## References

- [Supervisor Mode Execution Protection (SMEP) — Breaking Bits](https://breaking-bits.gitbook.io/breaking-bits/exploit-development/linux-kernel-exploit-development/supervisor-mode-execution-protection-smep)
- [SMEP: What is it, and how to beat it on Windows — j00ru](https://j00ru.vexillium.org/2011/06/smep-what-is-it-and-how-to-beat-it-on-windows/)
