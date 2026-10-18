# No-eXecute / Data Execution Prevention

> A per-page hardware permission (NX/XD/XN bit) that lets the OS mark data pages non-executable, so injected shellcode on the stack or heap cannot run — enforcing the W^X invariant.

## Mechanism

!!! note
    On x86-64 (long mode / PAE paging) the **NX bit is bit 63**, the most
    significant bit of a page-table entry. If the bit is `0` the page is
    executable; if `1`, instruction fetches from that page fault. Vendors name
    the same feature differently: AMD calls it **NX** (No-eXecute), Intel calls
    it **XD** (eXecute Disable), ARM calls it **XN** (eXecute Never, since
    ARMv6), and MIPS calls it **XI** (eXecute Inhibit). The OS uses it to
    separate the address space into data regions and code regions: stack, heap,
    and other writable mappings are marked non-executable, while `.text` stays
    executable but read-only. The combined policy — *no page is both writable and
    executable at the same time* — is **W^X** ("write xor execute").

Microsoft exposes this to userspace as **Data Execution Prevention (DEP)**,
shipped enabled since Windows XP SP2. Linux and the BSDs enforce equivalent
non-executable stack/heap mappings wherever the CPU exposes the NX bit.

## Walkthrough

A classic stack-smash that injects shellcode into a buffer and returns into it
worked before NX. With the stack mapped non-executable, the instruction fetch
from the stack page faults instead of running the payload.

Check whether a Linux binary requests an executable stack (the `GNU_STACK`
program header — `RWE` means executable, `RW` means NX-protected):

```sh
readelf -l ./vuln | grep -A1 GNU_STACK
```

??? example "Expected output (NX-protected stack)"
    ```text
    GNU_STACK      0x0000000000000000 0x0000000000000000 0x0000000000000000
                   0x0000000000000000 0x0000000000000000  RW     0x10
    ```
    The `RW` (not `RWE`) flag tells the kernel to map the stack without execute
    permission. A binary built with `gcc -z execstack` would instead show `RWE`,
    re-introducing the old injected-shellcode attack surface.

!!! warning
    NX/DEP only stops *executing attacker-supplied bytes as code*. It does
    **not** stop reuse of code that is already executable. That is why NX drove
    the shift from shellcode injection to **return-oriented programming (ROP)**
    and **ret2libc**, which chain existing executable gadgets and never need a
    writable+executable page.

## Detection

- `readelf -l` / `checksec` reports an executable (`RWE`) stack as a weakness.
- A `#PF` / segmentation fault with the instruction pointer inside a writable
  data mapping (stack/heap) is the typical signature of a blocked
  injected-shellcode attempt.

## Mitigation

NX is itself the mitigation, but it is incomplete on its own:

- Code-reuse attacks (ROP / ret2libc) sidestep
  it by reusing executable code, so NX is paired with
  [ASLR](address-space-layout-randomization.md) and
  [stack canaries](stack-canaries-stack-protector.md).
- JIT engines need writable-then-executable pages; W^X is enforced by flipping
  permissions (`mprotect`) rather than keeping a single `RWX` page.

## References

- [NX bit — Wikipedia](https://en.wikipedia.org/wiki/NX_bit)
- [CET Shadow Stack — The Linux Kernel documentation](https://docs.kernel.org/arch/x86/shstk.html)
