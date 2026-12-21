# ret2reg

> When a register (often `rax`) points at the attacker's buffer at the moment of `ret`, redirect execution there via a `jmp reg` / `call reg` gadget — no fixed shellcode address needed.

## Mechanism

!!! note "The invariant"
    To redirect control flow into injected code, an attacker normally needs the *address* of that code — which ASLR/PIE hides. **ret2reg** ("register spring") sidesteps the address problem: if, at the point of control-flow hijack, some register already holds a pointer **into the attacker's buffer**, then a single `jmp reg` or `call reg` gadget transfers execution there *without the attacker ever knowing the absolute address*.

    This commonly arises from the **calling convention**: a function's return value is placed in `rax`/`eax`. Input-handling functions such as `gets`, `strcpy`, `fgets` return a pointer to the very buffer they just filled — so right after they return, `rax` points at attacker data. A gadget like `jmp rax` (a "register spring") then lands execution in that buffer. The boundary is crossed because a stable register-relative entry point substitutes for an unknown absolute address. The `rsp`-based cousin (`jmp rsp` / `jmp esp`) is the same idea pointed at the stack — sometimes distinguished as *ret2esp*.

## Walkthrough

```python
# conceptual x86-64: rax points at the buffer after gets()/strcpy()
# find a gadget:  ROPgadget --binary ./target | grep 'jmp rax'
payload  = shellcode                 # placed at the start of the buffer (rax -> here)
payload += b'A'*(offset-len(shellcode))
payload += p64(jmp_rax_gadget)       # overwrite saved RIP; on ret -> jmp rax -> shellcode
```

Representative gadget forms found with a gadget finder:

```
jmp rax            # primary register spring
call rax
jmp rsp            # ret2esp variant: rsp points at stack-resident shellcode
```

??? example "Why rax is the usual choice"
    By the System V / cdecl convention the return value lands in `rax`/`eax`. Functions returning a pointer to user input (`gets`, `strcpy`, `fgets`) leave `rax` aimed at the buffer, making `jmp rax` a reliable spring. Other registers work too when a known one happens to point at controlled data, but suitable `jmp/call <reg>` gadgets for them may be scarcer.

!!! warning "Needs executable target memory"
    ret2reg only redirects control flow. If the destination page is **non-executable (NX/DEP)**, the jump lands but the shellcode cannot run — pair it with a permission-changing stage ([ret2mprotect](ret2mprotect.md) / [virtualprotect-mprotect-via-rop](virtualprotect-mprotect-via-rop.md)) or aim at already-executable memory. The address of the `jmp/call reg` gadget itself is still subject to ASLR/PIE and may need a leak; CET shadow stack can block the `ret` that reaches the gadget.

## Detection

- Control flow transferring into the stack/heap (writable data pages) immediately after a `jmp`/`call` through a register — atypical for legitimate code; CFI/IBT and DEP fault on it.
- Shellcode-like byte patterns at the start of an input buffer that a return value register points to.
- Stack canaries / ASan catch the upstream overflow.

## Mitigation

- **NX/DEP** prevents execution of the buffer the register points at (the most direct defense).
- **Intel CET — IBT** rejects indirect `jmp`/`call` to non-`ENDBR` targets, killing register-spring gadgets; **shadow stack** breaks the `ret` into the gadget.
- **ASLR/PIE** so the gadget address is unknown without a leak.
- Compiler **CFI** constrains indirect-branch targets.

## References

- [HackTricks — Ret2esp / Ret2reg](https://book.hacktricks.wiki/en/binary-exploitation/rop-return-oriented-programing/ret2esp-ret2reg.html)
- [The CTF Recipes — ret2reg](https://www.ctfrecipes.com/pwn/stack-exploitation/arbitrary-code-execution/ret2reg)
- [ir0nstone — Using ret2reg](https://ir0nstone.gitbook.io/notes/binexp/stack/reliable-shellcode/ret2reg/using-ret2reg)
- [Wikipedia — Register spring](https://en.wikipedia.org/wiki/Register_spring)

See also: [return-oriented-programming](return-oriented-programming.md), [ret2mprotect](ret2mprotect.md), [stack-pivot](stack-pivot.md), [virtualprotect-mprotect-via-rop](virtualprotect-mprotect-via-rop.md).
