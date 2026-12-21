# IOSurface property spray

> Attaching arbitrary-length `OSData` values to an IOSurface via the `s_set_value` external method spawns kernel `kalloc.x` allocations of a chosen size with attacker-controlled, read-back-able contents — a precise, non-destructive heap-grooming and infoleak primitive on iOS/macOS.

## Mechanism

!!! note
    An IOSurface can carry an arbitrary properties dictionary. When you serialize a value that is binary data, the kernel deserializes it into an `OSData` object, and `OSData` allocates its backing buffer from the anonymous `kalloc.x` zone whose size class fits the data. The invariant the attacker exploits: **the allocation size is a pure function of the data length you supply**, so by choosing a 56-byte payload you deterministically land in `kalloc.64`, a 24-byte payload lands in `kalloc.32`, and so on. Crucially the value is stored, not consumed — `IOSurfaceCopyValue` reads it straight back out of the same kernel buffer. That gives three capabilities at once: (1) drain/fill a specific zone to control adjacency before triggering a bug, (2) **reclaim** a just-freed chunk of a known size with controlled bytes, and (3) **disclose** kernel memory non-destructively by reading the value back after a corruption has rewritten it. Spraying thousands of these is cheap and leaves the heap in a predictable, inspectable state.

The kernel path is `IOSurfaceRootUserClient` external method **selector 9** = `s_set_value`, paired with `s_get_value` / `IOSurfaceCopyValue` for read-back.

## Walkthrough

1. **Open the IOSurface user client.**

```c
io_service_t  surf = IOServiceGetMatchingService(kIOMasterPortDefault,
                       IOServiceMatching("IOSurfaceRoot"));
io_connect_t  conn;
IOServiceOpen(surf, mach_task_self(), 0, &conn);
/* create one IOSurface to attach properties to; remember its surface ID */
```

2. **Spray controlled-size OSData via selector 9.** `s_set_value` takes a dynamic-length input struct: the first 4 bytes are the IOSurface ID, 4 bytes padding, then an XML/OSSerialize blob encoding `<array><data>...</data><string>KEY</string></array>`. 56 bytes of base64 data → an `OSData` backed in **kalloc.64**:

```c
/* conceptually: build {surfaceID, 0, OSArray[ OSData(56 bytes), "k0001" ]} */
IOConnectCallStructMethod(conn, 9 /* s_set_value */,
                          input_blob, input_len,
                          output, &output_len);
/* repeat with thousands of distinct keys to flood kalloc.64 */
```

Using the higher-level API the same thing is:

```c
CFDataRef d = CFDataCreate(NULL, payload, 56);          /* -> kalloc.64 */
IOSurfaceSetValue(surface, CFSTR("k0001"), d);          /* selector 9 under the hood */
```

3. **Reclaim a freed chunk.** After a use-after-free or double-free has put a 56-byte slot back on the `kalloc.64` freelist, the next sprayed `OSData` lands on exactly that slot — now populated with your bytes. This is the standard `spray_kernel_heap_with_zeroes()` / fake-object reclaim step.

4. **Read it back (infoleak).** If a corruption primitive overwrites bytes inside a sprayed value, recover them without freeing the object:

```c
CFTypeRef leaked = NULL;
IOSurfaceCopyValue(surface, CFSTR("k0001"), &leaked);   /* s_get_value */
/* CFDataGetBytePtr(leaked) now holds the disclosed kernel bytes */
```

In the extra_recipe chain this is exactly how the KASLR slide was recovered: a dangling `OSData` buffer slot was reallocated as an `IOSurfaceRootUserClient` instance and its contents read out via IOSurface properties.

??? example "Sizing the spray to a target zone"
    | payload bytes | OSData backing zone |
    |---------------|---------------------|
    | 1–32          | kalloc.32           |
    | 33–64 (e.g. 56) | kalloc.64         |
    | 65–128        | kalloc.128          |

    Pick the payload length to match the *target object's* size class, then allocate `objs_per_zone_page x n_pages` values to fully groom that zone before triggering the bug.

!!! warning
    Properties read back via `IOSurfaceCopyValue` are **non-destructive** — the object stays allocated — which is what makes this a clean disclosure primitive, but it also means stale sprays linger and must be `IOSurfaceRemoveValue`'d (or the surface released) to clean the zone, or later grooming becomes unpredictable. Also, very large sprays of distinct keys grow the surface's properties dictionary itself, which allocates too and can perturb the zones you are trying to shape.

## Detection

- Bursts of `IOSurfaceRootUserClient` external-method **selector 9** calls with many distinct keys and identically sized data are a strong heap-spray signature.
- Telemetry on `kalloc.32`/`kalloc.64` zone growth correlated with IOSurface property activity.
- KASAN/zone red-zoning catches the subsequent reclaim-of-freed-slot when a bug is also present.

## Mitigation

- Apple's data-PAC, zone segregation (`kalloc_type` / `kalloc_data`), and per-zone freelist randomization break the deterministic adjacency this relies on.
- Separating typed allocations (objects) from raw data buffers (`OSData`) prevents a sprayed data buffer from reclaiming a freed *object* slot.

## References

- [Writing an iOS Kernel Exploit from Scratch — chain 3 (Secfault Security)](https://secfault-security.com/blog/chain3.html)
- [A survey of recent iOS kernel exploits (Project Zero)](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [Grooming the iOS Kernel Heap (Azeria Labs)](https://azeria-labs.com/grooming-the-ios-kernel-heap/)
