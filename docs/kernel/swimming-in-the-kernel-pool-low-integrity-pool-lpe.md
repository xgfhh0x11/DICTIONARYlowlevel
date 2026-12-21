# Swimming in the Kernel Pool - low-integrity pool LPE

> Chaining a pool out-of-bounds read (for a low-integrity kASLR bypass) with a pool overflow into an arbitrary read/write, demonstrating modern Windows segment-heap (kLFH) pool exploitation from a sandbox-grade process.

## Mechanism

!!! note
    A low-integrity / AppContainer process (a browser renderer sandbox is the canonical
    model) is denied the easy kernel-base oracles — `EnumDeviceDrivers`,
    `NtQuerySystemInformation` — so the attacker cannot simply *ask* for kASLR. Connor
    McGarr's series shows that the **kernel pool itself** can be made to leak: by grooming
    the kernel Low-Fragmentation Heap (kLFH) so that a controlled, OOB-readable chunk sits
    next to an object containing a kernel pointer, an adjacent over-read becomes a kASLR
    bypass that works from low integrity. The security boundary is crossed not by one bug
    but by composing a relative read and a relative write across deterministically-placed
    pool chunks. The "swimming" theme: under the Windows segment heap, coalescing is gone in
    kLFH and `_POOL_HEADER` is unencoded, so same-size neighbors are stable and predictable —
    which is exactly what makes precise grooming feasible.

Key segment-heap facts the technique relies on:

- **kLFH** services 1–16,368-byte allocations via fixed size *buckets*; freed slots are not
  coalesced and are reused by same-size allocations — deterministic neighbor placement.
- The 0x10-byte `_POOL_HEADER` (x64) is **unencoded** in kLFH, so an over-read of an adjacent
  chunk is straightforward to interpret.
- A pool overflow into a same-bucket neighbor corrupts a *predictable* object type.

## Walkthrough

High-level reconstruction using HEVD (HackSys Extreme Vulnerable Driver) as the public,
intentionally-vulnerable target. Logical steps only:

1. **Trigger kLFH and groom:** spray many same-size pool objects (the series uses thousands
   of event objects via `CreateEventA`) to activate the bucket, then free every other one to
   create regular holes.
2. **Place a leaky neighbor:** fill holes with objects that contain a known kernel function
   pointer (e.g. a UAF object whose callback points into the driver).
3. **Relative read → kASLR:** invoke the OOB-read IOCTL (`DeviceIoControl`) with an oversized
   output length so `RtlCopyMemory` copies past the source chunk into the neighbor, returning
   the function pointer; subtract the known offset to recover the driver/kernel base.

```c
/* conceptual: oversized output length walks into the adjacent groomed chunk */
DeviceIoControl(hDev, IOCTL_OOB_READ, inBuf, inLen,
                outBuf, /* attacker-chosen, larger-than-source */ bigLen, &ret, NULL);
```

4. **Relative write → arbitrary R/W:** with layout known, drive a pool overflow into a
   neighbor whose corruption yields a controlled read/write (the series builds toward a PTE
   corruption to bypass SMEP/DEP under VBS/HVCI).

??? example "Why segment heap narrowed the toolbox"
    On Windows 7 pools, header/quota-process-pointer overwrites enabled many generic
    techniques. Under the segment heap these are mitigated, so the series leans on
    *data-only* style relative R/W and page-table corruption instead of header smashing.

Related building blocks: [kernel low-fragmentation heap
exploitation](kernel-low-fragmentation-heap-exploitation.md), [segment heap
exploitation](../primitive/segment-heap-exploitation.md), and the SMEP-bypass finisher via [page table
entry overwrite for SMEP/NX bypass](page-table-entry-overwrite-for-smep-nx-bypass.md).

## Detection

- Mass allocation/free of identical pool objects (e.g. thousands of `CreateEventA` followed
  by alternating `CloseHandle`) is an anomalous grooming fingerprint observable to EDR.
- `DeviceIoControl` calls whose **output buffer length exceeds** any plausible response size,
  or repeated IOCTLs probing a third-party driver from a low-integrity token.
- Bugchecks inside `RtlCopyMemory`/driver IOCTL handlers with corrupted adjacent
  `_POOL_HEADER` tags indicate overflow attempts.

## Mitigation

- **Driver hygiene:** validate copy length against the *actual* allocation size; prefer
  `ExAllocatePool2` (zero-inits, enforced on modern Windows) and bounds-checked copies.
- **Platform:** VBS + HVCI and kCFG raise the cost of converting R/W into code execution;
  SMEP/SMAP and KASLR remain in force.
- **Surface reduction:** keep third-party kernel drivers patched and block vulnerable signed
  drivers; restrict which processes can reach attack-surface IOCTLs.

## References

- [Swimming In The (Kernel) Pool, Part 1 (Connor McGarr)](https://connormcgarr.github.io/swimming-in-the-kernel-pool-part-1/)
- [Swimming In The (Kernel) Pool, Part 2 (Connor McGarr)](https://connormcgarr.github.io/swimming-in-the-kernel-pool-part-2/)
