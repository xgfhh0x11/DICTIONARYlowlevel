# Smith (kfd PUAF)

> A WebContent-reachable physical-use-after-free (PUAF) method in the public `kfd` project, built on an XNU virtual-memory integer overflow (CVE-2023-32434), that leaves dangling page-table entries usable to bootstrap kernel read/write on iOS/macOS.

## Mechanism

!!! note
    `kfd` ("kernel file descriptor") is a public research project whose exploit
    methods all converge on a **PUAF primitive** — *physical* use-after-free.
    Unlike a normal UAF (a dangling pointer to a virtual address), a PUAF leaves
    the process with **dangling page-table entries (PTEs)** that still map
    physical pages the kernel has freed and may reallocate. The invariant
    broken by `puaf_smith` is the integrity of XNU's VM accounting around
    memory-entry / mapping size arithmetic: CVE-2023-32434 is an integer
    overflow in XNU virtual-memory handling
    (`mach_make_memory_entry_64`-family size math) that lets a mapping outlive
    the kernel's bookkeeping for the underlying physical pages. The result is
    dangling PTEs — user space can read and write physical pages the kernel
    later hands to fresh kernel objects.

`puaf_smith` is notable because it is reachable from the **WebContent**
sandbox, making CVE-2023-32434 a browser-to-kernel stepping stone (the same CVE
Apple flagged as possibly exploited in the wild and the basis of the
deterministic "Trigon" exploit; `kfd` packages it as one of several PUAF
methods alongside `physpuppet` and `landa`).

## Walkthrough

High-level, from the public `kfd` writeups (`exploiting-puafs.md`):

1. Trigger the VM size-overflow bug to obtain dangling PTEs over a set of
   physical pages (the PUAF primitive).
2. Force the kernel to reallocate those now-dangling physical pages with a
   chosen, manipulable kernel object.
3. Read/modify that object **directly from user space** through the surviving
   PTEs, with no kernel-side checks.
4. Bootstrap an initial `kread`/`kwrite` method, then chain into a stable,
   generic kernel read/write (KRKW) primitive.

!!! warning
    The exact bug-triggering arithmetic, the object chosen for reallocation,
    and the KRKW bootstrap are in the public repo and are intentionally not
    reproduced here. This entry is conceptual.

## Detection

- On managed Apple fleets: devices below the fix (iOS 16.5.1 / macOS 13.4.1)
  flagged by MDM minimum-OS policy — the primary exposure signal.
- Panic logs referencing VM map / memory-entry teardown, or
  physical-page reuse inconsistencies; repeated VM-related kernel panics from a
  sandboxed app or from WebContent.
- Downstream jailbreak/compromise indicators: unexpected kernel read/write,
  unsigned code execution, or `kernel_task`-equivalent access after browser
  rendering of untrusted content.

## Mitigation

- **Patch**: CVE-2023-32434 was fixed in iOS 16.5.1 and macOS 13.4.1 — keep
  devices updated; enforce minimum-OS via MDM.
- Apple platform defenses (PPL/SPTM, PAC, `kalloc_type` zone segregation, page
  protection) constrain converting a PUAF into durable kernel control; see
  [page-protection-layer-bypass-via-debug-registers](page-protection-layer-bypass-via-debug-registers.md)
  and [pac-signing-gadget-bypass](pac-signing-gadget-bypass.md).
- Lockdown Mode reduces remote attack surface that would feed a
  WebContent-reachable chain.

## References

- [felix-pb/kfd — README](https://github.com/felix-pb/kfd/blob/main/README.md)
- [felix-pb/kfd — exploiting-puafs writeup](https://github.com/felix-pb/kfd/blob/main/writeups/exploiting-puafs.md)
