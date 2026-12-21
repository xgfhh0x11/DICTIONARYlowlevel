# Xen CMPXCHG8B operand-size emulator infoleak (CVE-2016-9932)

> The x86 instruction emulator used an over-general operand size for `CMPXCHG8B`/`CMPXCHG16B`, returning extra bytes of uninitialized hypervisor stack to the guest.

## Mechanism

!!! note "Bug class / invariant"
    `CMPXCHG8B` operates on an 8-byte operand and `CMPXCHG16B` on a 16-byte
    operand — the operand size is *always* 8 or 16. Xen's emulator instead used a
    "wrong, fully general" operand-size value in some paths, so when it copied an
    emulation result back toward the guest it transferred **more bytes than the
    instruction actually defines**. Those extra bytes came from uninitialized
    hypervisor stack. The invariant violated is that **only the architecturally
    defined operand bytes may be returned to the guest**; the emulator leaked
    up to 96 bits (64-bit guest) or 32 bits of hypervisor data.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-200.

1. A guest executes `CMPXCHG8B`/`CMPXCHG16B` on memory that Xen must emulate.
2. The emulator computes the result buffer using an incorrect, generalized
   operand size rather than the fixed 8/16-byte width.
3. The over-sized copy hands stale hypervisor stack bytes back to the guest,
   leaking information usable to defeat hypervisor ASLR or stage further attacks.

## Detection

- Hard to observe directly (pure read leak). Watch for guests triggering frequent
  emulated lock/`CMPXCHG` operations against MMIO/emulated regions.
- Correlate with later exploitation indicators (e.g. KASLR-defeating behavior).

## Mitigation

- **Apply the XSA-200 patch** (affected Xen 3.3–4.7; 4.8+ already correct), which
  constrains the emulator copy to the architectural operand width.
- Defense in depth: zero-initialize emulator scratch buffers; keep hypervisor
  current.

## References

- [Xen Security Advisory XSA-200](https://xenbits.xen.org/xsa/advisory-200.html)
- [NVD: CVE-2016-9932](https://nvd.nist.gov/vuln/detail/CVE-2016-9932)
