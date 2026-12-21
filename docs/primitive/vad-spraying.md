# VAD spraying

> Issuing many `VirtualAlloc` reservations so the resulting Virtual Address Descriptor nodes make the process address-space layout predictable, placing attacker data at guessable addresses a kernel/driver bug will dereference.

## Mechanism

Every user-mode memory reservation is described by a Virtual Address Descriptor (`_MMVAD`) node in a per-process, self-balancing (AVL) VAD tree. When code calls `VirtualAlloc`, the Memory Manager "creates a VAD entry immediately, but the corresponding page directory and/or page table entries are not created until a reference to the allocated memory is made" — allocation is lazy and reservation is cheap.

!!! note
    The structural fact that makes VAD spraying work: a reservation's *address* is decided when the VAD node is inserted, not when pages are touched, and the Memory Manager hands out address ranges deterministically given a known starting point. By issuing a large, ordered series of reservations an attacker imposes a predictable layout on the user portion of the address space. Two defensive consequences follow. First, the kernel resolves faults by walking *this* tree: "the Memory Manager will consult the VAD tree … find the corresponding VAD by checking the address range of each node … the protection bits … will be examined and the PTE control bits will then be constructed." So the contents/protection an attacker chose for a sprayed range are exactly what a kernel dereference into that range will see. Second, before Windows 8 "bottom-up and top-down allocations were not randomized by ASLR," so `VirtualAlloc`/`MapViewOfFile` landed at predictable addresses — the original enabler of address-prediction sprays (and, on older systems, mapping the null page for `NULL`-deref bugs).

VAD spraying is the address-layout cousin of pool/heap grooming: instead of arranging objects *inside* an allocator, it arranges *whole reserved ranges* so that a chosen virtual address is backed by attacker-controlled bytes when a kernel or driver bug reads/writes a user pointer or jumps through one.

## Walkthrough

High-level and conceptual, from public Windows internals / kernel-exploitation material:

1. **Reserve many ranges.** Call `VirtualAlloc` repeatedly to create a dense, ordered set of VAD nodes covering a target address (classically a low, repeating value).

    ```text
    for i in 0..N:
        VirtualAlloc(target_base, region_size, MEM_RESERVE|MEM_COMMIT, prot)
    ```

2. **Back the chosen address.** Commit and fill the range that contains the address the kernel bug will dereference with controlled data (a fake object, a function pointer, or a small payload).
3. **Let the kernel walk the VAD.** When the buggy kernel path dereferences the user-controlled address, a fault is resolved against the attacker's VAD node, yielding the attacker's bytes/protection.
4. **(Legacy NULL-deref variant.)** On pre-mitigation systems, reserve address 0 so a kernel `NULL`-pointer dereference lands in attacker memory.

??? example "Why the VAD, not the heap"
    Heap/pool grooming controls *which neighbor* a victim object gets; VAD spraying controls *what address* resolves to attacker data. They are complementary: a kernel exploit often grooms the pool to win a race, then uses a VAD-backed user range to host the fake structure the corrupted pointer will reference.

## Detection

- **Telemetry**: an unusual volume of `NtAllocateVirtualMemory`/`VirtualAlloc` reservations from a single process, especially many small same-size regions or reservations targeting low/fixed addresses, is consistent with spraying; surface via ETW (`Microsoft-Windows-Kernel-Memory`) or EDR.
- **Memory forensics**: tools that enumerate the VAD tree (e.g. Volatility `vadinfo`/`vadtree`, WinDbg `!vad`) reveal large numbers of identically sized/protected private regions — an anomaly for most benign processes.
- **Executable user mappings**: a flood of `PAGE_EXECUTE_READWRITE` private reservations, or commits at suspicious fixed addresses, is a high-value alert.

## Mitigation

- **Bottom-up/top-down ASLR (Windows 8+)** randomizes the base of `VirtualAlloc`/`MapViewOfFile` allocations; on 64-bit, **high-entropy ASLR** gives bottom-up "1 TB of variance … 24 bits of entropy," so an attacker "do[es] not have enough memory available to spray the amount that would be needed."
- **NULL-page / low-address allocation is blocked** for the NULL-deref variant on modern Windows (the bottom 64 KB of address space cannot be mapped by normal user code).
- **SMEP** prevents the kernel from executing user-mode pages, and **HVCI/Memory Integrity + kCFG** block jumping into or trusting user-controlled code/pointers, neutralizing the execute-from-sprayed-range goal.
- Enable `/DYNAMICBASE` + `/HIGHENTROPYVA` and avoid loading non-ASLR images that re-introduce predictable addresses.

## References

- [The Windows Concept Journey — VAD Tree (Shlomi Boutnaru)](https://medium.com/@boutnaru/the-windows-concept-journey-vad-tree-virtual-address-descriptor-tree-5cd9a1cc3f53)
- [Windows Address Translation Deep Dive, Part 3 — Machines Can Think (bsodtutorials)](https://bsodtutorials.wordpress.com/2024/05/14/windows-address-translation-deep-dive-part-3/)
- [Software defense: mitigating common exploitation techniques — Microsoft MSRC](https://www.microsoft.com/en-us/msrc/blog/2013/12/software-defense-mitigating-common-exploitation-techniques)
- [virtualalloc-heap-spraying](virtualalloc-heap-spraying.md)
