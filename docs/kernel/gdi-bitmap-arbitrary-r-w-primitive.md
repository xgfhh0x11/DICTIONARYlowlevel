# GDI Bitmap (SURFOBJ) arbitrary R/W primitive

> A Windows kernel technique that abuses GDI bitmap objects (SURFOBJ pvScan0) with SetBitmapBits/GetBitmapBits to build a stable, data-only kernel arbitrary read/write.

## Mechanism

!!! note "Why a bitmap becomes kernel R/W"
    A GDI bitmap's kernel `SURFOBJ` contains `pvScan0`, a pointer to the bitmap's
    first scan line. `SetBitmapBits` / `GetBitmapBits` write/read bytes **directly
    through `pvScan0`**. If a kernel bug lets an attacker corrupt `pvScan0`, those
    well-formed GDI APIs become an arbitrary kernel write and read — a data-only
    primitive that needs no kernel code execution, so it sidesteps SMEP / SMAP /
    CFG. The "manager/worker" pattern keeps the primitive stable and repeatable.

## Walkthrough

Conceptual, high-level reproduction drawn from public writeups. The `pvScan0`
offset and bitmap header layout differ by architecture and OS version (reported
Win7 through Win10 pre-1607, 32/64-bit).

1. Allocate two bitmaps, designated "manager" and "worker," grooming them in the
   session pool.
2. Use the kernel vulnerability to overwrite the manager bitmap's `pvScan0` so it
   points at the worker bitmap's `pvScan0` field.
3. Call `SetBitmapBits` on the manager to overwrite the worker's `pvScan0` with
   any target kernel address.
4. Call `GetBitmapBits` / `SetBitmapBits` on the worker to read / write arbitrary
   kernel memory at that address.
5. Repeat step 3 to retarget the worker, giving a stable, repeatable arbitrary
   kernel R/W.
6. Use the R/W to locate `_EPROCESS` and perform
   [token stealing](eprocess-token-stealing.md) or patch privileged structures.

## Detection

- A single user process creating / freeing large numbers of bitmap (GDI) objects
  (pool-spray signature).
- win32k / GDI pool-corruption bugchecks from failed grooming.
- EDR behavioral chains: heavy `CreateBitmap` + `SetBitmapBits`/`GetBitmapBits`
  usage followed by token / integrity escalation.
- Kernel-pool integrity / GDI type-isolation alerts on patched Windows.
- Privilege escalation with no corresponding kernel module load (data-only
  attack indicator).

## Mitigation

- Windows 10 Anniversary (1607)+ GDI hardening removed/randomized kernel-address
  fields and added type isolation, breaking the classic manager/worker primitive
  (hence the "pre-1607" scope).
- Apply the OS patch for whatever underlying kernel write bug enables the
  `pvScan0` overwrite.
- Win32k syscall filtering / lockdown for sandboxed processes to limit GDI
  reachability.
- HVCI / VBS, SMEP / SMAP, and Kernel CFG — while data-only attacks bypass some,
  they constrain follow-on stages.
- Keep systems on builds with low-fragmentation / segment-heap and pool-integrity
  defenses.

## References

- [Kernel Exploitation: GDI Bitmap Abuse (Win7-10 32/64bit) — fuzzysecurity](https://fuzzysecurity.com/tutorials/expDev/21.html)
