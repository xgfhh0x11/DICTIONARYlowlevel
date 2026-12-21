# Landa (kfd PUAF)

> A VM-copy race in XNU (CVE-2023-41974) leaves dangling page-table entries pointing at freed physical pages — a physical use-after-free that kfd converts into kernel read/write.

## Mechanism

!!! note
    A PUAF ("physical use-after-free") is not a dangling *virtual* pointer like an ordinary UAF; it is a dangling *physical* page. The attacker ends up with a page-table entry (PTE) that still grants read/write to a physical page, while that same page has already been returned to the kernel's free list. The kernel may then hand that page to any subsystem, but the attacker keeps reading and writing it through the stale PTE — crossing the user/kernel boundary at the physical-memory level. Landa reaches this state through a race in XNU's VM copy path: as in P0 issue 2361, destination-entry validation and the physical page copy are not held under one continuous lock, so the map lock can be dropped mid-operation. Landa targets map entries in the "in transition" state rather than read-only mappings.

## Walkthrough

Conceptual steps from the public kfd `landa.md` writeup:

1. **Setup:** craft source and destination virtual-memory regions with carefully arranged map entries (one wired to block competing wiring, one shared, and a large clipped range) so the copy takes the slow path.
2. **Race:** run a VM copy from source to destination concurrently with a memory-wiring (`mlock`-style) spinner thread. While the copy drops the map lock to physically copy a page, the spinner wires pages into the cleared PTEs before object references are reconciled.
3. **Trigger:** deallocate the final destination entry so its backing object is reaped without disconnecting the mappings. The physical pages return to the free list while PTEs still reference them read/write — the PUAF.
4. **PUAF to R/W:** the kfd-shared stage reallocates the freed pages as controllable kernel objects, corrupts non-PAC pointers inside them via syscalls, and bootstraps stable arbitrary kernel read/write.

??? example "Why it is repeatable (illustrative)"
    A losing race leaves kernel state uncorrupted, so the attacker simply retries; a winning race yields a PUAF over a bounded set of pages. Because failure is safe and no post-exploit cleanup is required, the whole sequence can loop until kernel R/W is obtained.

## Detection

- iOS version/patch state is the strongest signal: a device on a build older than iOS 17.0 / macOS 14.0 is vulnerable to Landa (CVE-2023-41974).
- Kernel panics referencing VM map entry consistency, "page still has mappings," or PPL free-list checks around the time of exploitation.
- Repeated, rapid panic-and-recover cycles consistent with a retried race; jailbreak/exploit artifacts and unexpected kernel read/write capability appearing in MDM/EDR telemetry.

## Mitigation

!!! warning
    A PUAF gives an attacker raw physical-page read/write, which largely bypasses virtual-memory mitigations (KASLR and `kalloc_type` help little; PPL "does very little" against the technique). Patching the underlying race is the real fix.

- **Apple patch:** the `vm_map` copy race was fixed; Landa (CVE-2023-41974) is patched in **iOS 17.0 and macOS 14.0**. Companion kfd PUAFs `physpuppet` and `smith` were patched earlier (iOS 16.4 and 16.5.1 respectively).
- **OS update guidance:** keep devices on iOS 17.0 / macOS 14.0 or later; fleet policy should block enrollment or flag devices stuck on known-vulnerable builds.
- Data-pointer **PAC** and **`zone_require`** raise the cost of the PUAF-to-R/W conversion but do not remove the primitive — the patched race is the durable mitigation.

## References

- [kfd writeups/landa.md — felix-pb/kfd (GitHub)](landa.md)
- [kfd writeups/exploiting-puafs.md — felix-pb/kfd (GitHub)](https://github.com/felix-pb/kfd/blob/main/writeups/exploiting-puafs.md)
- [kfd README — felix-pb/kfd (GitHub)](https://github.com/felix-pb/kfd/blob/main/README.md)
