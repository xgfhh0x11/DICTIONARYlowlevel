# Stack Pivoting

> Redirect `rsp` onto an attacker-controlled buffer so a fake stack / ROP chain executes, used when the real overflow space is too small to hold the full chain.

## Mechanism

!!! note "The invariant"
    `ret`, `pop`, and `leave` all treat whatever `rsp` points at as trustworthy control data: `ret` jumps to `[rsp]`, `pop reg` consumes `[rsp]`, and `leave` does `mov rsp, rbp; pop rbp`. None of these instructions validate that `rsp` still points at the *legitimate* call stack. Stack pivoting weaponizes that: if the attacker can load `rsp` with an address they control, every subsequent `ret`/`pop` walks an **attacker-owned fake stack** instead of the real one.

    This matters because a vulnerable buffer often leaves only a few bytes past the saved return address — enough for a two- or three-link chain, but not a full ROP payload. The attacker stashes the real (long) chain elsewhere (a `bss` buffer, an earlier `read`, an environment variable) and uses the tiny window to execute a single **pivot gadget** that points `rsp` at that larger region. From there the full chain runs.

## Walkthrough

Conceptual flow, following ROP Emporium's *pivot* challenge and public ctf writeups. Common pivot gadgets and what each does:

| Gadget | Effect | Source register |
|---|---|---|
| `pop rsp; ret` | `rsp` ← `[rsp]` | next stack qword |
| `xchg rax, rsp; ret` | swap `rax`/`rsp` | `rax` (set via `pop rax`) |
| `leave; ret` | `rsp ← rbp; pop rbp` | controlled `rbp` |
| `add rsp, N; ret` | slide `rsp` by N | fixed offset |

```text
# Small overflow: only room for a 3-link chain.
[ saved_rip ] -> pop rax ; ret      # rax = address of large fake stack
              -> xchg rax, rsp ; ret # rsp now points into the fake stack
              -> (execution continues at the big ROP chain stashed earlier)
```

The `leave; ret` variant is especially common: many functions end in `leave; ret`, so by overwriting the saved `rbp` with `(fake_stack - 8)`, the epilogue's `mov rsp, rbp` lands `rsp` on the attacker's buffer and the following `ret` enters the fake chain ("stack migration").

??? example "Finding pivot gadgets"
    ```bash
    $ ROPgadget --binary ./pivot | grep -E 'xchg .*rsp|pop rsp|leave ; ret|add rsp'
    0x...: xchg rax, rsp ; ret
    0x...: leave ; ret
    0x...: pop rsp ; ret
    ```
    The attacker also needs a known address for the fake stack — often obtained by a leak (see [`address-leak`](address-leak.md)) or a fixed `bss` region in a non-PIE binary.

## Detection

- `rsp` jumping to a region that is not the thread's mapped stack (heap, `bss`, mmap'd buffer) is a classic anomaly — stack-pointer-vs-stack-base checks in EDR / hardware (Intel CET shadow stack) flag it.
- A `ret`/`call` whose target was reached via an `rsp` value that does not match the shadow stack triggers a control-protection (`#CP`) fault.
- Crash forensics showing `rsp` pointing into heap/data segments after a function epilogue is a strong post-mortem signal.

## Mitigation

- **[Intel CET shadow stack](../mitigation/intel-cet-shadow-stack.md)** keeps a protected copy of return addresses; a pivot that diverts `rsp` and `ret`s to a forged address mismatches the shadow stack and faults.
- **Stack canaries** ([FORTIFY/`-fstack-protector`](../mitigation/fortify-source.md)) detect the linear overflow that usually precedes a pivot.
- **[ASLR](../mitigation/address-space-layout-randomization.md)** denies the attacker a known fake-stack address absent a leak; **[NX](../mitigation/no-execute-data-execution-prevention.md)** forces the fake stack to hold a ROP chain rather than shellcode (does not stop the pivot itself, but constrains what follows).

## References

- [ROP Emporium — pivot challenge](https://ropemporium.com/challenge/pivot.html)
- [Stack Pivoting — HackTricks](https://hacktricks.wiki/en/binary-exploitation/stack-overflow/stack-pivoting.html)
- [Basic ROP Techniques and Tricks — TrustFoundry](https://trustfoundry.net/2019/07/18/basic-rop-techniques-and-tricks/)
- [Stack pivoting — The CTF Recipes](https://www.ctfrecipes.com/pwn/stack-exploitation/arbitrary-code-execution/stack-pivoting)
