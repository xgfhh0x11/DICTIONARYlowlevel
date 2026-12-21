# QEMU savevm/loadvm VMState buffer overflow

> Insufficient bounds validation when QEMU deserializes device state on snapshot restore / incoming migration can overflow a host heap buffer in the VMState load path.

## Mechanism

!!! note
    QEMU serialises every emulated device's state through the **VMState** framework for
    `savevm`/`loadvm` snapshots and for live migration (`migrate -incoming`). On
    restore, `vmstate_load_state()` walks each device's field descriptors and copies the
    serialised stream into in-memory structures. The isolation invariant: a device's
    load handler must treat the incoming stream as **untrusted** and validate every
    length/count/index before using it to size a copy or index an array. When a handler
    trusts an attacker-influenceable length field from the stream — accepting a count or
    size larger than the destination buffer — the copy overflows a host-process heap
    allocation. The trust boundary crossed is *the snapshot/migration source → the host
    QEMU process*: a malicious or tampered snapshot (or a hostile migration peer) gains
    a memory-corruption primitive inside QEMU.

## Walkthrough

!!! warning
    Documented as a bug **class**. This entry is conceptual — I could not confirm a
    single canonical CVE for this exact title from a primary source, so it is marked
    `unverified` and gives no specific offsets. Treat as a pattern to audit, not a PoC.

1. An attacker supplies a crafted state image: either a tampered `savevm` snapshot file
   restored with `loadvm`, or a hostile peer on the receiving side of a migration.
2. The crafted VMState stream sets a device field's length/element-count larger than the
   destination buffer the device's `*_load`/`get` handler allocates or expects.
3. `vmstate_load_state()` (or the device's custom `.get`) copies that many bytes/elements
   into the undersized host buffer → heap overflow in the QEMU process.

```text
malicious snapshot / migration stream
   └─► vmstate_load_state() -> device .get handler
         trusts stream-provided length  ──► oversized memcpy into host heap buffer
```

Expected observable on a vulnerable build: heap corruption / crash during `loadvm` or
`migrate -incoming`; on a hardened build the load handler rejects the out-of-range field.

## Detection

- Host: ASAN/instrumented QEMU flags the OOB write during `loadvm`/incoming migration;
  crashes correlated with loading a specific snapshot or accepting a migration.
- Operationally: snapshots/migrations from outside the trust boundary are the risk
  surface — treat their provenance as a signal.

## Mitigation

- Only `loadvm`/migrate from **trusted** sources; never restore attacker-supplied images.
- Keep QEMU patched; device `*_load` handlers must bounds-check all stream-derived
  lengths/counts (the upstream hardening pattern for VMState).
- Authenticate/encrypt migration channels (TLS) so a peer cannot inject crafted state.
- Sandbox QEMU (seccomp, sVirt) so a load-path overflow is contained.

## References

- QEMU migration / VMState documentation — <https://www.qemu.org/docs/master/devel/migration.html>
