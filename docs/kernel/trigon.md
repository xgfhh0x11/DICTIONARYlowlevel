# Trigon (CVE-2023-32434)

> An integer overflow in XNU's `mach_make_memory_entry_64` memory-entry bounds check, used in Operation Triangulation, that yields a deterministic PUAF-style kernel read/write primitive on iOS/macOS.

## Mechanism

!!! note "Bug class: integer overflow in a Mach memory-entry bounds check"
    XNU lets user space create *named memory entries* (handles to ranges of an address space) via `mach_make_memory_entry_64` / `mach_make_memory_entry_internal`. When a sub-entry is carved out of a parent entry, the kernel validates that the requested window fits inside the parent. The disclosed root cause is that this validation is an *unchecked addition* of attacker-influenced 64-bit quantities, conceptually of the form:

    ```c
    /* representative of the vulnerable check */
    if ((offset + *size + parent_entry->data_offset) > parent_entry->size)
        return KERN_INVALID_ARGUMENT;
    ```

    Because `offset` and `size` are caller-controlled and the sum is computed in modular 64-bit arithmetic (CWE-190), an attacker can choose values that **wrap past 2^64**. A near-maximal `size` (e.g. `0xFFFF…C000`) combined with a small `offset` makes `offset + *size` overflow to a tiny number that passes the `> parent_entry->size` test. The kernel then trusts a memory entry that nominally spans astronomically more memory than the parent (writeups cite an ~18 PB span).

    The security boundary that breaks is the **virtual-to-physical mapping invariant**: a memory entry whose backing range is larger than its parent can later be mapped to reference physical pages the process was never granted. Combined with avoiding the "internal" flag (which would trip panic-on-OOB page-table checks), the over-sized entry becomes a route to map *arbitrary physical addresses* into the process, the foundation of a deterministic kernel R/W primitive that never corrupts heap metadata and never panics.

## Walkthrough

This is a conceptual reconstruction of the publicly documented Trigon chain (alfiecg_dev). It is intentionally high level — no offsets or gadget chains.

1. **Forge an oversized memory entry.** Call the memory-entry creation path with an `offset`/`size` pair chosen to overflow the bounds check, using a graphics/IOSurface-backed object as the parent so the entry is non-`internal` and avoids the panic checks that guard kernel page-table pages.
2. **Map arbitrary physical memory.** Map the forged entry and use the over-large window to reference physical addresses outside the parent's true backing. A `MAPPING_BASE` is derived dynamically by locating known handoff structures (DRAM bounds) inside already-mapped memory, so a target physical address is reached as an offset from that base.
3. **Locate the kernel.** On A10(X)-class devices protected by KTRR, the writeup reads MMIO limit registers to bound the kernel's physical region, then scans for the Mach-O header (`MH_EXECUTE`) and recovers the kernel virtual base from the `__TEXT` segment.
4. **Stable kernel R/W.** Rather than reading page tables directly (which would panic), the technique walks the physical-to-virtual bookkeeping to find non-page-table pages, identifies IOSurface objects living there, and corrupts their pointers to obtain controlled kernel reads and writes.

!!! warning "Why \"deterministic\" matters for defenders"
    Unlike race- or heap-corruption-based exploits, this chain is described as never failing and never panicking. There is **no crash artifact** to detect after the fact — the exploit's stealth is precisely the absence of the instability blue teams often rely on. Detection must therefore lean on patch state and behavioral telemetry, not panic logs.

See also [`puaf-primitive.md`](puaf-primitive.md) for the page-UAF-style primitive class this generalizes, [`page-uaf.md`](page-uaf.md), and [`kernel-task-port.md`](kernel-task-port.md) for the kind of full-kernel-control goal such R/W primitives feed into.

## Detection

- **Patch / version telemetry first.** Any device below the fixed builds (iOS/iPadOS 15.7.7 or 16.5.1; macOS 11.7.8 / 12.6.7 / 13.4.1; watchOS 8.8.1 / 9.5.2) is exposed. MDM and inventory tooling that flags out-of-date OS builds is the most reliable signal.
- **Operation Triangulation IOCs.** This bug shipped inside the Triangulation chain; Kaspersky and Apple published network and on-device indicators (e.g. anomalous `Data Usage`/networkd patterns, suspicious processes, and triangle_check artifacts). Hunt with those published IOC sets rather than for the bug itself.
- **Behavioral anomalies of a successful R/W primitive.** A process that suddenly gains kernel-level capability may exhibit downstream effects — unexpected entitlement use, tampering with security daemons, or persistence attempts — that EDR/MDM compliance checks can surface even when the memory bug leaves no trace.
- **Crash logs are largely silent here.** Because the technique is deterministic, the usual `kernel panic`/`Jetsam` forensic trail is unreliable; absence of panics is not evidence of absence.

## Mitigation

- **Apply the vendor patch.** Apple fixed CVE-2023-32434 by adding improved input validation to the memory-entry bounds check. Updating to the fixed builds above is the definitive mitigation.
- **Keep devices in supported-update state** via MDM so emergency patches land quickly; this class of in-the-wild 0-day is closed only by the OS update.
- **Defense-in-depth that raised the bar** on the same hardware: KTRR (read-only kernel text) and PPL (Page Protection Layer) constrain what a R/W primitive can do — the chain had to work *around* them, which is why it targets physical mapping and IOSurface objects rather than patching kernel text. Lockdown Mode reduces remote attack surface for high-risk users targeted by such spyware.
- **Compiler/OS hardening for the bug class:** overflow-checked arithmetic and saturating bounds checks on user-controlled size/offset arithmetic prevent the wrap that underlies CWE-190 memory-entry confusions.

## References

- [NVD — CVE-2023-32434](https://nvd.nist.gov/vuln/detail/CVE-2023-32434)
- [Trigon: developing a deterministic kernel exploit for iOS (part 1) — alfiecg_dev](https://alfiecg.uk/2025/03/01/Trigon.html)
- [Trigon — The Apple Wiki](https://theapplewiki.com/wiki/Trigon)
- [alfiecg24/Trigon (GitHub)](https://github.com/alfiecg24/Trigon)
