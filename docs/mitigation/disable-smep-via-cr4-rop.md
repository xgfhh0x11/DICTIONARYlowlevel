# Disable SMEP via CR4 ROP

> ROP into a `mov cr4, rdi` gadget to clear CR4.SMEP (bit 20) / SMAP (bit 21), re-enabling a ret2usr payload — defeated by modern CR4 pinning.

## Mechanism

!!! note
    CR4.SMEP (bit 20, `0x100000`) makes the CPU fault when ring-0 executes a
    user-accessible page; CR4.SMAP (bit 21, `0x200000`) faults on ring-0 *data*
    access to user pages. A kernel exploit hijacks control flow and ROPs to a
    gadget that loads an attacker value into RDI and executes `mov cr4, rdi`
    (inside `native_write_cr4()`). Choosing a CR4 value with bits 20/21 cleared
    disables SMEP/SMAP, after which the chain can `ret` into userspace — the
    canonical [ret2usr](../kernel/ret2usr.md) escalation.

The invariant SMEP enforces (kernel never executes user pages) is broken by a
single write to CR4; CR4 pinning restores it.

## Walkthrough

CR4 bit constants: `X86_CR4_SMEP` = bit 20 (`0x100000`), `X86_CR4_SMAP` = bit 21
(`0x200000`).

Pre-pinning chain:

```text
pop rdi ; ret          -> 0x6f0          ; CR4 with SMEP/SMAP cleared
mov cr4, rdi ; ret     (native_write_cr4)
ret                    -> userspace escalation stub (commit_creds(...))
```

??? example "CR4 pinning (Linux 5.1+, Kees Cook)"
    Sensitive bits are stored read-only-after-init and re-asserted after every
    write:

    ```c
    /* mask = X86_CR4_SMEP | X86_CR4_SMAP | X86_CR4_UMIP, in cr4_pinned_bits */
    if (unlikely((val & cr4_pinned_bits) != cr4_pinned_bits)) {
        bits_missing = ~val & cr4_pinned_bits;
        val |= bits_missing;
        goto set_register;            /* re-assert the bits */
    }
    WARN_ONCE(bits_missing, "CR4 bits went missing: %lx!?\n", bits_missing);
    ```

On a pinned kernel the SMEP-clearing write becomes a no-op and trips `WARN_ONCE`
in dmesg.

## Detection

A pinned kernel logs `CR4 bits went missing` via `WARN_ONCE` (hence relevance of
[dmesg_restrict](dmesg-restrict.md) to attackers).

## Mitigation

CR4 pinning (covers SMEP/SMAP/UMIP, later +FSGSBASE) defeats the trivial "call
`native_write_cr4`" route. It is *not* general ROP/CFI protection: bypasses keep
CR4 untouched and ROP the full `prepare_kernel_cred`/`commit_creds` sequence in
kernel, or use a raw `mov`-to-CR4 gadget that isn't the pinned helper. See
[SMEP](supervisor-mode-execution-prevention.md) and
[SMAP](supervisor-mode-access-prevention.md).

## References

- [x86/asm: Pin sensitive CR4 bits (Kees Cook, linux-hardening patch)](https://patchwork.kernel.org/project/linux-hardening/patch/20190618045503.39105-3-keescook@chromium.org/)
