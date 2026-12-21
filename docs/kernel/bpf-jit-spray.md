# BPF JIT Spray (ret2bpf)

> Encode shellcode bytes inside BPF immediate constants that the kernel JIT places in executable kernel memory, then jump into the middle of a JITed instruction to execute it — bypassing SMEP.

## Mechanism

!!! note
    The Linux BPF JIT compiles BPF programs into native x86 and places them via
    `module_alloc` in the kernel module region. Compiled programs are **page-aligned
    (4 KB)**, making addresses partly predictable. A BPF "load immediate" of an
    attacker-chosen 32-bit constant compiles to `mov $imm32, %eax`, so the immediate bytes
    sit in **executable kernel memory**. By redirecting execution **into the middle** of
    the instruction (past the opcode byte), the CPU reinterprets the immediate bytes as a
    different instruction stream — the embedded shellcode. Because the code lives in
    kernel space, **SMEP does not apply** (SMEP only blocks the kernel from executing
    *userspace* pages).

## Walkthrough

A BPF `mov` of constant `0xa8XXYYZZ` emits:

```text
b8 ZZ YY XX a8        mov $0xa8XXYYZZ, %eax
```

Jumping to the **second byte** makes the CPU decode `ZZ YY XX` as a payload instruction,
then `a8 b8` → `test $0xb8, %al`. The `0xa8` constant acts as a **separator gadget** that
harmlessly consumes the next `mov`'s `b8` opcode, so a chain of BPF immediates concatenates
3-byte payload fragments into a working routine. A full
`commit_creds(prepare_kernel_cred(0))` privesc payload can be built entirely from such
fragments.

The "ret2bpf" variant additionally reuses a JITed region after a UAF: dangle a pointer to
freed memory that is reclaimed by a JITed BPF program, then redirect control into the
JITed (executable) bytes.

!!! warning
    The address still has per-load offset/entropy; the spray fills many programs to raise
    the probability that a jump lands inside a controlled JITed page. Predictability dropped
    sharply once constant blinding shipped (below).

## Mitigation

**Constant blinding** randomizes the immediates so attackers cannot predict the bytes: the
JIT XORs each chosen immediate with a random constant and XORs again before use,
destroying the "return into the middle of JITed code" technique. Implemented by Daniel
Borkmann. Controls:

- `net.core.bpf_jit_enable` sysctl gates the JIT.
- `net.core.bpf_jit_harden = 2` blinds constants even for root.
- `CONFIG_BPF_JIT_ALWAYS_ON` / hardening configs further constrain the JIT.

## References

- [Attacking hardened Linux systems with kernel JIT spraying](http://mainisusuallyafunction.blogspot.com/2012/11/attacking-hardened-linux-systems-with.html)
- [security things in Linux v4.7 — bpf_jit_harden (Kees Cook)](https://outflux.net/blog/archives/2016/10/03/security-things-in-linux-v4-7/)
