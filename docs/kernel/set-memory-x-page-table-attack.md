# set_memory_x page-table attack

> Abuse `set_memory_x()` (or directly corrupt page-table entries to clear the NX bit) so a writable kernel page becomes executable, letting injected shellcode run in kernel mode.

## Mechanism

The `set_memory_*()` API changes attributes of a kernel virtual address range by editing the page-table entries that map it. The kernel header states the attributes include *"Cacheability, Executability, Read/Write, Presence, Encryption."* `set_memory_x(addr, numpages)` clears the **NX** bit (`_PAGE_NX` on x86; UXN/PXN on arm64) on the PTEs covering `numpages`, turning the range executable; `set_memory_nx()` does the inverse.

!!! note
    Executability is, at bottom, a single page-table bit. An attacker who can either (a) invoke `set_memory_x()` on a kernel region they also control the contents of, or (b) corrupt the relevant PTE directly to clear NX, makes attacker-written bytes in a *writable* kernel page executable. That defeats W^X / NX for that page and gives a place to land kernel shellcode without needing a pure-ROP payload.

## Walkthrough

The relevant kernel surface (signatures and semantics):

```c
/* include/linux/set_memory.h (generic no-op stubs when CONFIG_ARCH_HAS_SET_MEMORY unset) */
static inline int __must_check set_memory_x(unsigned long addr,  int numpages){ return 0; }
static inline int __must_check set_memory_nx(unsigned long addr, int numpages){ return 0; }
/* arch/x86 supplies the real implementation that walks/splits PTEs */
```

Conceptual attack path once a write or call primitive exists:

1. Stage shellcode into a writable kernel page (e.g. a BPF map, a sprayed slab object, or the direct map).
2. Either call `set_memory_x(page, 1)` via a hijacked function pointer/ROP, **or** locate and clear the `_PAGE_NX` bit in that page's PTE using a page-table write primitive.
3. Redirect control flow to the now-executable page; the shellcode runs in ring 0 (e.g. `commit_creds(prepare_kernel_cred(0))`).

Expected result: a page that was W and NX becomes W+X, and execution of its contents succeeds in supervisor mode.

## Mitigation

Strict kernel W^X (`CONFIG_STRICT_KERNEL_RWX`), making `set_memory_*` paths and the page tables themselves read-only where possible, hypervisor-enforced W^X via SLAT (EPT/NPT), and CFI to stop reaching the executable page through a corrupted pointer all blunt this. Treat any data-only write that can reach a PTE's NX bit as RIP-equivalent.

## References

- [Linux source: arch/x86/include/asm/set_memory.h](https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/include/asm/set_memory.h)
- [Linux source: include/linux/set_memory.h](https://raw.githubusercontent.com/torvalds/linux/master/include/linux/set_memory.h)
