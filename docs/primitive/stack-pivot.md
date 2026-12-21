# Stack pivot

> Redirecting the stack pointer (RSP/ESP) into attacker-controlled memory so a longer ROP chain can run where the original buffer was too small.

## Mechanism

A stack buffer overflow often gives you only a handful of bytes past the saved
return address — not enough to lay out a full ROP chain. A stack pivot solves
this by pointing RSP at memory you fully control (a heap buffer, BSS, or a region
you leaked/sprayed), so `ret`/`pop` instructions then consume *your* fake stack.

!!! note
    The invariant abused is that RSP is just a register: the CPU treats whatever
    RSP points at as "the stack," with no integrity tied to its location.
    Pivoting simply loads a chosen value into RSP, after which "we take control of
    the RSP register and fake the location of the stack," enabling a complete ROP
    chain where space previously prohibited one. The pivot gadget itself is the
    one piece of control flow you reach with the small overflow; everything after
    runs from the new stack.

Common pivot gadgets, smallest footprint first:

- `pop rsp ; ret` — most direct, needs only 8 bytes after RIP, but rarely exists.
- `leave ; ret` — equals `mov rsp, rbp ; pop rbp`, so it moves a controlled RBP
  into RSP. Overwrite the saved RBP (8 bytes before RIP) with your target, set
  RIP to the `leave; ret` gadget, and RSP follows RBP. Most space-efficient.
- `xchg eax, esp ; ret` (or `xchg rsp, rax`) — pair with a `pop rax` to load the
  pivot address into RAX, then swap it into RSP.
- `mov rsp, rbp ; ret` / `add rsp, <n> ; ret` — direct or relative adjustments.

## Walkthrough

Find pivot gadgets with ROPgadget (or ropper):

```bash
$ ROPgadget --binary ./vuln --only "leave|ret"
0x0000000000401a3d : leave ; ret

$ ROPgadget --binary ./vuln | grep -E "pop rsp|xchg .*sp"
0x0000000000401c11 : pop rsp ; ret
0x0000000000400b9d : xchg eax, esp ; ret
```

`leave; ret` pivot with pwntools — overwrite saved RBP with the fake-stack
address and return into the `leave; ret`:

```python
from pwn import *
context.arch = 'amd64'
e = ELF('./vuln')
leave_ret = 0x401a3d                 # mov rsp,rbp ; pop rbp ; ret
fake_stack = 0x404800                # attacker-controlled (e.g. BSS we filled)

# 1) write the ROP chain at fake_stack via an earlier read/overflow
# 2) overflow: [pad][saved RBP = fake_stack][RIP = leave_ret]
payload  = b'A'*offset_to_rbp
payload += p64(fake_stack)           # becomes RSP after leave
payload += p64(leave_ret)            # RIP
```

??? example "Watching the pivot in gdb"
    ```text
    pwndbg> b *0x401a3d           # the leave;ret
    pwndbg> c
    pwndbg> info registers rsp
    rsp  0x7fffffffe0a0
    pwndbg> si                    # mov rsp, rbp ; pop rbp
    pwndbg> info registers rsp
    rsp  0x404808                 # <-- pivoted onto fake_stack+8, ROP runs from here
    ```
    After the `leave`, RSP holds the attacker address; the trailing `ret` then
    fetches its next "return address" from the fake stack.

The same primitive applies in kernel exploitation (a controlled `rsp` after a
corrupted task/IRQ stack lets the chain run from a userland-mapped page).

## Detection

Shadow stacks (Intel CET) detect the mismatch when `ret` targets diverge from the
recorded call stack. Anomalous RSP values pointing into heap/BSS are visible in
crash dumps and to ROP-detection instrumentation.

## Mitigation

[Intel CET shadow stack](../mitigation/intel-cet-shadow-stack.md) and
[stack canaries](../mitigation/master-tls-canary-overwrite.md) (the pivot is
usually reached through a stack overflow);
[NX/DEP](../mitigation/no-execute-data-execution-prevention.md) forces the pivot
to feed a ROP chain rather than shellcode, and
[ASLR/PIE](../mitigation/address-space-layout-randomization.md) raises the cost
of locating both gadgets and the fake stack.

## References

- [ir0nstone — Stack Pivoting](https://ir0nstone.gitbook.io/notes/binexp/stack/stack-pivoting)
- [HackTricks — Stack Pivoting](https://hacktricks.wiki/en/binary-exploitation/stack-overflow/stack-pivoting.html)
