# ret2mprotect

> A ROP chain that calls `mprotect` to make an attacker-controlled region readable-writable-executable (RWX), then jumps into shellcode placed there — defeating NX/DEP without an executable mapping up front.

## Mechanism

!!! note "The invariant"
    NX/DEP enforces **W^X**: writable pages (the stack, heap, BSS) are not executable, so injected shellcode cannot run directly. The invariant defenders rely on is that an attacker who controls *data* cannot turn it into *code*.

    `mprotect(addr, len, prot)` is a legitimate syscall that changes the protection of an existing mapping. If an attacker already controls the instruction pointer (via a stack overflow / ROP), they can *legitimately* invoke `mprotect` to set `prot = PROT_READ|PROT_WRITE|PROT_EXEC` (numeric value `7`) on the page containing their buffer, then redirect execution into it. The boundary is crossed not by violating W^X mechanically but by **using the program's own ability to relax page permissions** against itself. It is the code-execution counterpart of [ret2syscall](ret2syscall.md) and the Linux analogue of [virtualprotect-mprotect-via-rop](virtualprotect-mprotect-via-rop.md).

## Walkthrough

Conceptual chain (x86-64 System V): load the three arguments, call `mprotect`, then return into the now-executable buffer.

```python
# conceptual, pwntools-style — addresses/offsets are target specific
rop  = b'A'*offset
rop += p64(pop_rdi) + p64(page_addr)   # rdi = page-aligned base of the region
rop += p64(pop_rsi) + p64(0x1000)      # rsi = length
rop += p64(pop_rdx) + p64(0x7)         # rdx = PROT_READ|WRITE|EXEC
rop += p64(mprotect_addr)              # call mprotect(page, len, 7)
rop += p64(shellcode_addr)             # return into shellcode in the RWX region
```

Common variations:

- **Syscall form** (no libc symbol): set `rax = 10` (x86-64 `__NR_mprotect`) / `eax = 0x7d` (i386), set the arg registers, and use a `syscall`/`int 0x80` gadget — overlaps [ret2syscall](ret2syscall.md).
- **mprotect + read**: make the region RWX, then `read(0, region, n)` to stage shellcode *after* relaxing permissions, avoiding a fixed shellcode address.
- **`rdx` scarcity** often forces [ret2csu](ret2csu.md) (or its 2.34+ successor) to set the third argument.

??? example "Layout notes"
    `addr` must be **page-aligned** (mask off the low 12 bits). A NOP sled before the real shellcode tolerates imprecision in the jump target. With PIE/ASLR the `page_addr`, `mprotect`, and gadget addresses all require a prior leak.

!!! warning "Modern obstacles"
    `seccomp` filters frequently **block `mprotect`** (or block making a page both writable and executable), neutralizing this technique. Intel CET shadow stack breaks the ROP returns; W^X-only kernels and `MDWE`/`PROT_MAX` further restrict re-permissioning.

## Detection

- An `mprotect`/`mmap` call that sets `PROT_EXEC` on a region that was writable — especially the stack or heap — is a high-fidelity signal; EDR/`auditd`/`ptrace` syscall monitors can flag `mprotect(..., PROT_READ|PROT_WRITE|PROT_EXEC)`.
- Execution transferring into a page that was just re-permissioned (W->X transition) within the same control flow.
- Underlying overflow caught by stack canaries / ASan.

## Mitigation

- **seccomp-bpf** allowlists that forbid `mprotect` with `PROT_EXEC`, or forbid W+X simultaneously.
- **Kernel W^X / MDWE** (`PR_SET_MDWE`, `MAP_FIXED` hardening) preventing writable->executable transitions.
- **Intel CET shadow stack / IBT** and CFI to break the ROP chain.
- **PIE + ASLR + Full RELRO** so the chain needs a leak; avoid info leaks.

## References

- [HackTricks — No-exec / NX](https://book.hacktricks.wiki/en/binary-exploitation/common-binary-protections-and-bypasses/no-exec-nx.html)
- [Failing Silently — ROP Exploit: mprotect() and Shellcode](https://failingsilently.wordpress.com/2017/12/17/rop-exploit-mprotect-and-shellcode/)
- [Rahul Mishra — Return to mprotect (defeating NX)](https://rivian96.github.io/blogs/return-to-mprotect/)
- [B1rby/Pwn-Journey — ret2mprotect](ret2mprotect.md)

See also: [ret2syscall](ret2syscall.md), [virtualprotect-mprotect-via-rop](virtualprotect-mprotect-via-rop.md), [ret2csu](ret2csu.md), [return-oriented-programming](return-oriented-programming.md).
