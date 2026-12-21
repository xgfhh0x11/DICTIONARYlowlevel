# VirtualProtect/mprotect via ROP (DEP disable)

> Use a ROP chain to call `mprotect` (Linux) or `VirtualProtect` (Windows), flipping an attacker-controlled region to executable, then jump into the now-runnable shellcode — defeating NX/DEP.

## Mechanism

NX/DEP marks data pages (stack, heap) non-executable, so injected shellcode
cannot run directly. But the *code* that decides page permissions —
`mprotect`/`VirtualProtect` — is itself legitimate, executable, and reachable.
Return-oriented programming chains existing gadgets to marshal arguments and call
that function, asking the OS to make the shellcode's page executable. Once the
page is `RWX`, control transfers into it and runs native code. The chain is a
**one-shot bootstrap**: ROP only has to survive long enough to call one function
and pivot.

!!! note
    The argument-passing detail is the whole trick. On Linux x86-64 the SysV ABI
    puts args in `rdi, rsi, rdx`; `mprotect(void *addr, size_t len, int prot)`
    needs `rdi=page-aligned addr`, `rsi=len`, `rdx=7` (`PROT_READ|WRITE|EXEC`).
    On Windows x64 the fastcall ABI uses `rcx, rdx, r8, r9`; `VirtualProtect`
    additionally requires `lpflOldProtect` (4th arg) to point at a **writable**
    dword, or the call fails.

## Walkthrough

`mprotect` requires a page-aligned address and accepts `PROT_READ`(1),
`PROT_WRITE`(2), `PROT_EXEC`(4) — so `prot = 7` is RWX. Conceptual x86-64 chain
(addresses illustrative):

```
# goal: mprotect(buf & ~0xfff, 0x1000, 7); jmp buf
pop rdi ; ret          -> 0x404000        # page-aligned target page
pop rsi ; ret          -> 0x1000          # length
pop rdx ; ret          -> 0x7             # PROT_READ|PROT_WRITE|PROT_EXEC
mprotect               -> &mprotect       # call it
<addr of shellcode in that page>          # return into now-RWX shellcode
```

Building it with pwntools (illustrative, not weaponized):

```python
from pwn import *
rop = ROP(elf)
rop.mprotect(page_base, 0x1000, 7)   # marks the page RWX
rop.raw(shellcode_addr)              # return into the RWX page
payload = b"A"*offset + rop.chain()
```

On Windows the equivalent calls
`VirtualProtect(lpAddress, dwSize, PAGE_EXECUTE_READWRITE /*0x40*/, &oldProtect)`;
because the 4th parameter must point to a valid writable variable, the chain
reserves a scratch dword (often in `.data`) for `lpflOldProtect` and, per the API,
should follow up with `FlushInstructionCache` for cache coherency before executing
the region.

??? example "mprotect(2) / VirtualProtect signatures"
    ```c
    /* Linux */
    int  mprotect(void *addr, size_t size, int prot);  /* addr page-aligned; prot=7 -> RWX */
    /* Windows */
    BOOL VirtualProtect(LPVOID lpAddress, SIZE_T dwSize,
                        DWORD flNewProtect /*0x40 PAGE_EXECUTE_READWRITE*/,
                        PDWORD lpflOldProtect /*must be writable*/);
    ```

## Mitigation

`ret2syscall`-style chains are blunted by **CET shadow stacks** (return-address
integrity) and **IBT/endbr** (indirect-branch landing pads). W^X policy plus
hardened loaders, and SELinux/grsecurity `mprotect` restrictions
(`PROT_EXEC` deny on writable mappings), prevent the page flip. ASLR forces a
prior `address-leak` to locate `mprotect`/`VirtualProtect` and the gadgets.

## References

- [mprotect(2) — Linux manual page](https://man7.org/linux/man-pages/man2/mprotect.2.html)
- [VirtualProtect function (memoryapi.h) — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
