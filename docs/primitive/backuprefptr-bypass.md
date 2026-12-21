# BackupRefPtr (MiraclePtr) bypass

> Defeat Chromium's `raw_ptr<T>`/BackupRefPtr UAF mitigation by reaching the freed object through a pointer that BRP does not protect — a raw `T*`, non-PartitionAlloc memory, an OOB/arithmetic escape, or quarantine exhaustion.

## Mechanism

!!! note
    `raw_ptr<T>` (MiraclePtr / BackupRefPtr, "BRP") adds a reference count to each
    PartitionAlloc slot's metadata. `raw_ptr<T>`'s constructor/destructor/assignment
    maintain that count, and on `free` the slot is **quarantined** (poisoned, e.g. with an
    `0xEF` pattern) and kept out of reuse while any dangling `raw_ptr<T>` still references
    it. This neutralizes the UAF window *for pointers held in a `raw_ptr<T>`*. The bypass
    surface is everything BRP does not cover: the protection is tied to the `raw_ptr<T>`
    wrapper and to PartitionAlloc-managed memory, so any path that touches the freed object
    without going through a live `raw_ptr<T>` is unaffected.

## Walkthrough

Bypass angles (from the Chromium `raw_ptr.md` design doc):

1. **Extracted raw pointer.** A `T*` obtained via `.get()` or implicit conversion is no
   longer tracked; dereferencing it after free is a normal UAF.
2. **Non-PartitionAlloc memory.** Stack, `mmap`, V8/Oilpan heaps, and TLS are outside
   BRP; UAFs there are unprotected.
3. **OOB / pointer arithmetic.** Dereferencing a *dangling* pointer that has been advanced
   out of its slot is undefined and not covered; traits like `AllowPtrArithmetic` exist for
   exactly such pointers.
4. **Quarantine exhaustion.** The quarantine has finite capacity; spraying frees can evict
   the victim slot so it is reallocated and reused despite a dangling `raw_ptr<T>`.
5. **Unprotected configurations.** Platforms/builds where BRP is not default-enabled, or
   pointers explicitly marked `DisableDanglingPtrDetection` / `kMayDangle` /
   `DanglingUntriaged`.

```cpp
// conceptual: raw_ptr keeps the slot quarantined...
raw_ptr<Obj> p = pool.Allocate();
Obj* raw = p.get();      // (1) raw escapes BRP tracking
pool.Free(p);            // slot quarantined w.r.t. p, but 'raw' is unguarded
raw->vtable_call();      // UAF still reachable through 'raw'
```

!!! warning
    BRP raises cost and reliability for UAF exploitation but is explicitly *not* a complete
    UAF defense — the doc enumerates these gaps. Bug classes other than raw-pointer UAF
    (type confusion, OOB write, JS/Oilpan lifetime bugs) are out of scope by design.

## Detection

- Chromium dangling-pointer detector (`DanglingUntriaged` triage), ASan, and the
  `0xEF`-poison checks flag use of quarantined slots in instrumented builds.

## Mitigation

- Migrating more pointers to `raw_ptr<T>`, shrinking `.get()` escapes, larger quarantine,
  and complementary defenses (`*Scan`, PartitionAlloc guard regions, type-safe allocators).

## References

- [raw_ptr<T> (MiraclePtr / BackupRefPtr / BRP) — chromium/src base/memory/raw_ptr.md](https://chromium.googlesource.com/chromium/src/+/main/base/memory/raw_ptr.md)
- [Use-after-freedom: MiraclePtr — Google Online Security Blog](https://security.googleblog.com/2022/09/use-after-freedom-miracleptr.html)
