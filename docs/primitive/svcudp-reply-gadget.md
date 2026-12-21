# svcudp_reply gadget

> A fixed-offset gadget inside glibc's Sun RPC `svcudp_reply` that, given control of `rdi`, chains two memory dereferences into an indirect `call` — a controllable call / stack-pivot primitive used in leakless ret2dlresolve and FSOP chains.

## Mechanism

!!! note "The invariant"
    `svcudp_reply` is ordinary library code, but a short instruction window a few bytes in (`svcudp_reply+26` on common glibc builds) forms a powerful gadget: it walks a pointer chain rooted at `rdi` and ends in an indirect call. Because it lives at a stable offset in libc, an attacker who knows the libc base (and controls `rdi`) gets a **controllable call** without needing a clean `pop`-driven gadget — the kind of primitive that is otherwise scarce in modern libc.

    The representative sequence (per public pwn writeups) is:
    ```asm
    mov   rbp, [rdi+0x48]      ; rbp := *(rdi+0x48)   (attacker-influenced)
    mov   rax, [rbp+0x18]      ; rax := *(rbp+0x18)
    lea   r13, [rbp+0x10]
    mov   dword [rbp+0x10], 0
    mov   rdi, r13
    call  [rax+0x28]           ; indirect call through a chosen pointer
    ```
    The boundary crossing: the gadget never validates that `rdi` points at a real RPC transport handle. If the attacker supplies a crafted structure (or aims `rdi` at a controlled libc object such as `_IO_2_1_stdout_`), each dereference lands on attacker-placed pointers, and the final `call [rax+0x28]` transfers control to a target of their choosing — frequently a `leave; ret` to pivot the stack (see [`stack-pivoting`](stack-pivoting.md)) onto a ROP chain.

## Walkthrough

Conceptual reproduction following the public `dl_runtime_resolve + svcudp_reply` writeup. The gadget is used where the attacker controls `rdi` at a call site but lacks register-loading gadgets:

1. **Stage the pointer chain.** Place a value at `[rdi+0x48]` so `rbp` becomes a region the attacker controls (e.g. a fake structure or a known libc object filled by an earlier write).
2. **Plant the call target.** At `[rbp+0x18]` put a pointer `rax` such that `[rax+0x28]` holds the desired next address — commonly the address of `leave; ret`.
3. **Trigger.** Calling `svcudp_reply+26` with the prepared `rdi` runs the chain and `call [rax+0x28]` executes. With a `leave; ret` there, `rsp` migrates onto the attacker's fake stack and a full ROP chain (e.g. a [`ret2dlresolve`](got-plt-overwrite.md)-style resolve of `system`) executes.

??? example "Why this gadget specifically"
    It is valued in **leakless** scenarios: combined with `ret2dlresolve`, it lets an attacker who controls only `.text` and a long writable region drive an indirect call and stack pivot without leaking a libc address first. The exact offset (`+26`) and field offsets (`0x48`, `0x18`, `0x28`) are glibc-version-specific; defenders should treat them as illustrative, not universal.

## Detection

- A `call` originating inside `svcudp_reply` in a process that does **not** use Sun RPC / `librpcsvc` is anomalous; symbolized stack traces or `perf`/EDR call-graphs showing this entry are a strong signal.
- An indirect call target inside libc that immediately pivots `rsp` into a heap/`bss` region (stack-pointer outside the mapped stack) pairs the gadget with its typical follow-on.
- CFI/shadow-stack faults at the `call [rax+0x28]` site indicate a forged call target.

## Mitigation

- **[Clang CFI](../mitigation/clang-cfi.md)** / forward-edge control-flow integrity rejects the indirect `call [rax+0x28]` to a non-type-matching target.
- **[Intel CET shadow stack](../mitigation/intel-cet-shadow-stack.md)** catches the subsequent `leave; ret` stack pivot when the return address mismatches.
- Building libc without the legacy Sun RPC code (modern glibc moved RPC to the separate `libtirpc`, removing `svcudp_reply` from libc) eliminates the gadget; keep libc current.
- Generic hardening — [ASLR](../mitigation/address-space-layout-randomization.md) and [Full RELRO](got-plt-overwrite.md) — raises the cost of locating libc and abusing the GOT the chain often targets.

## References

- [dl_runtime_resolve attack + svcudp_reply 控制栈 (writeup with full instruction sequence)](https://ywhkkx.github.io/2022/08/23/dl_runtime_resolve%20attack+svcudp_reply%E6%8E%A7%E5%88%B6%E6%A0%88/)
- [Ret2dlresolve — The CTF Recipes](https://www.ctfrecipes.com/pwn/stack-exploitation/arbitrary-code-execution/code-reuse-attack/ret2dlresolve)
- [pwnlib.rop.rop — Return Oriented Programming (pwntools)](https://docs.pwntools.com/en/stable/rop/rop.html)
