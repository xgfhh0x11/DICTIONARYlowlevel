# Stack buffer overflow

> Writing past a stack-allocated buffer, overwriting saved registers and the return address to redirect control flow.

## Mechanism

Per MITRE CWE-121: "A stack-based buffer overflow condition is a condition where
the buffer being overwritten is allocated on the stack (i.e., is a local
variable or, rarely, a parameter to a function)." The stack frame lays out, from
lower to higher addresses, the local buffers, the saved frame pointer (SFP), and
the saved return address (RET).

!!! note
    The invariant exploited is the **stack frame's fixed layout**: a function's
    locals sit *below* the saved return address, and unbounded copies grow toward
    higher addresses. As Aleph One ("Smashing the Stack for Fun and Profit")
    observes when a 250-byte string is copied into a smaller buffer: "all 250
    bytes after buffer in the stack are being overwritten. This includes the SFP,
    RET, and even \*str!" Because RET is the address the CPU jumps to on `ret`,
    controlling the bytes that land on it means: "a buffer overflow allows us to
    change the return address of a function. In this way we can change the flow of
    execution of the program." CWE-121 is `ChildOf` CWE-787 (Out-of-bounds Write)
    and CWE-788 (Access of Memory Location After End of Buffer).

## Walkthrough

MITRE's Example 1 — a fixed buffer with an unbounded `strcpy`:

```c
#define BUFSIZE 256
int main(int argc, char **argv) {
    char buf[BUFSIZE];
    strcpy(buf, argv[1]);   // no guarantee argv[1] <= 256 bytes
}
```

Find the offset from the buffer to the saved RET, then overwrite it. With
pwntools:

```python
from pwn import *
context.arch = 'amd64'
io = process('./vuln')
# cyclic pattern finds the exact offset to RIP
payload = cyclic(200)
io.sendline(payload)
# after crash, read $rsp from the core / gdb, then:
offset = cyclic_find(0x6161616c)          # -> e.g. 264
payload = b'A'*offset + p64(0xdeadbeef)   # overwrite saved return address
io.sendline(payload)
```

??? example "Confirming the overwrite in gdb"
    ```text
    $ gdb -q ./vuln
    pwndbg> run $(python3 -c 'print("A"*264 + "BBBBBBBB")')
    Program received signal SIGSEGV.
    pwndbg> info registers rip
    rip  0x4242424242424242   <-- 'BBBBBBBB' landed on the return address
    ```
    `rip` holding `0x4242...` proves control of the saved RET. From here the
    overwrite usually targets a known address — `ret2win`, a libc call
    ([ret2libc](ret2libc.md)), or a chain ([return-oriented-programming](return-oriented-programming.md)).

## Detection

A stack canary mismatch aborts with `*** stack smashing detected ***`.
AddressSanitizer reports `stack-buffer-overflow` via poisoned redzones. Crashes
with a controlled `rip`/`eip` are a strong signal during fuzzing.

## Mitigation

Stack canaries
([master TLS canary](../mitigation/master-tls-canary-overwrite.md) guards the
saved RET), [NX/DEP](../mitigation/no-execute-data-execution-prevention.md) to
block shellcode on the stack,
[ASLR/PIE](../mitigation/address-space-layout-randomization.md),
[shadow stacks (Intel CET)](../mitigation/intel-cet-shadow-stack.md), and
[FORTIFY_SOURCE](../mitigation/fortify-source.md). Use length-bounded APIs
(`strncpy`/`snprintf`) and memory-safe languages.

## References

- [CWE-121: Stack-based Buffer Overflow](https://cwe.mitre.org/data/definitions/121.html)
- [Aleph One — Smashing the Stack for Fun and Profit (Phrack 49:14)](http://phrack.org/issues/49/14.html)
