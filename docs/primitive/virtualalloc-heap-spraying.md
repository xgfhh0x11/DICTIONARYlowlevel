# VirtualAlloc heap spraying

> Using large, page-aligned `VirtualAlloc` `MEM_COMMIT` regions to place attacker-controlled data at a known/guessable address (the precise-allocation spray, e.g. the historical `0x0c0c0c0c` pattern).

## Mechanism

`VirtualAlloc` reserves and commits memory directly at the virtual-memory layer rather than through a process heap. Because it returns large, contiguous, page-aligned regions and (pre-Windows 8) placed them at predictable addresses, it became the workhorse of *precise* heap spraying: "flooding a process's heap with large, predictable patterns of data."

!!! note
    The property a defender must grasp: ordinary `malloc`/`HeapAlloc` placement is governed by allocator internals and hard to aim, but `VirtualAlloc` gives **fine-grained control at the virtual-memory level** with **predictable placement through large contiguous blocks**. Spray enough such regions and a chosen address — classically the repeating value `0x0c0c0c0c` on 32-bit — is overwhelmingly likely to fall inside attacker-controlled bytes. The repeated word does double duty: it is both a valid pointer *and* an instruction-stream NOP-equivalent, so a corrupted control-flow target that lands "anywhere in the spray" slides into the payload. `VirtualAlloc` can also request **executable** memory (`PAGE_EXECUTE_READWRITE`), which historically let the sprayed bytes be executed directly, sidestepping the heap's non-executable defaults.

This is the user-mode address-prediction sibling of [vad-spraying](vad-spraying.md): the spray's reliability comes from the sheer volume of committed, identical regions making one address statistically certain to be attacker-owned, not from grooming any one allocator's free lists.

## Walkthrough

High-level and conceptual, from public heap-spray write-ups:

1. **Build the payload unit.** Compose a region of a NOP sled (e.g. `0x90` bytes, or `0x0c0c0c0c` words that act as NOP-equivalents) followed by the payload.
2. **Commit many large regions.** Repeatedly `VirtualAlloc` large `MEM_COMMIT` blocks and fill each with the payload unit:

    ```text
    for i in 0..N:
        p = VirtualAlloc(NULL, BIG, MEM_COMMIT|MEM_RESERVE, prot)
        fill(p, nop_sled + payload)
    ```

3. **Make the target address valid.** Spray enough that a guessed address (historically `0x0c0c0c0c`) lands inside one of the regions.
4. **Trigger the bug.** A memory-corruption primitive redirects control flow or a dereferenced pointer to the guessed address, which now resolves to attacker bytes.

??? example "Why `0x0c0c0c0c`"
    On x86 the byte `0x0c` decodes as the harmless `OR AL, imm8`, so a run of `0x0c0c0c0c` behaves as a NOP sled while the dword value `0x0c0c0c0c` is simultaneously a usable jump/read address — a single constant that satisfies both the "where do I point" and "what executes when I get there" requirements of the classic spray.

## Detection

- **API telemetry**: a process issuing an abnormal number of large `VirtualAlloc`/`NtAllocateVirtualMemory` commits, especially with `PAGE_EXECUTE_READWRITE`, is a strong spray indicator; collect via ETW or EDR.
- **Content heuristics**: many committed regions sharing one repeating pattern (NOP sled + payload) is detectable by scanning committed private memory.
- **Crash context**: a control-flow transfer or fault at a round, repeating address (e.g. `0x0c0c0c0c`) in committed private memory is a tell-tale of a landed spray.

## Mitigation

- **DEP/NX** stops execution from data pages, defeating the execute-from-spray model unless the attacker also obtains executable memory.
- **Bottom-up/top-down ASLR (Windows 8+)** randomizes `VirtualAlloc`/`MapViewOfFile` bases; **high-entropy ASLR** on 64-bit gives bottom-up "1 TB of variance … 24 bits of entropy," so "systems today do not have enough memory available to spray the amount that would be needed."
- **CFG/XFG** validates indirect call targets, so even a hit in the spray is rejected as an invalid call destination.
- Application-level **nullpage/known-address reservation** and disabling RWX allocations (W^X policy) remove the predictable, executable landing zones the technique relies on.

## References

- [Heap Spraying with VirtualAlloc: A Deep Dive into Exploitation Tactics (SecWithShobhit)](https://medium.com/@SecWithShobhit/-3918446f8140)
- [Software defense: mitigating common exploitation techniques — Microsoft MSRC](https://www.microsoft.com/en-us/msrc/blog/2013/12/software-defense-mitigating-common-exploitation-techniques)
- [Heap spraying (Wikipedia)](https://en.wikipedia.org/wiki/Heap_spraying)
- [heap-spray](heap-spray.md)
- [vad-spraying](vad-spraying.md)
