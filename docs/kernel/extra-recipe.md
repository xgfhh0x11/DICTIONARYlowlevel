# extra_recipe (CVE-2017-2370)

> A fully controlled kernel heap overflow in the XNU `mach_voucher_extract_attr_recipe_trap`, turned via ipc_kmsg corruption and exception-oriented exploitation into a stable iOS kernel read/write.

## Mechanism

!!! note "The invariant that is broken"
    CVE-2017-2370 is a fully controlled kernel heap buffer overflow in the XNU
    mach trap `mach_voucher_extract_attr_recipe_trap`. The code (copy-pasted from
    `host_create_mach_voucher_trap`) validated a size but then passed the
    attacker-supplied `args->recipe_size` to `copyin` instead of the validated,
    capped value, so a `kalloc` allocation is overflowed with attacker-controlled
    bytes. The broken invariant is "bytes copied in == validated/allocated size."
    The overflow is used to corrupt the `ikm_size` field of an adjacent
    `ipc_kmsg`, making the kernel believe a message buffer is larger than it is
    (see [ipc_kmsg ikm_size corruption](ipc-kmsg-spray-ikm-size-corruption.md)).

## Walkthrough

Conceptual reproduction drawn from the Project Zero writeup.

1. Reach the trap from an unprivileged context and overflow a `kalloc` buffer
   with controlled data into a neighboring `ipc_kmsg`, corrupting its `ikm_size`.
2. Groom the heap so the corrupted `ipc_kmsg` is a preallocated message buffer
   attached to an exception handler port.
3. Register that port as a thread's exception handler, then deliberately fault a
   thread (controlled register state) so the kernel writes the exception message
   (with attacker register values) out of bounds via the inflated `ikm_size` —
   a repeatable controlled OOB write without re-triggering the bug.
4. Use this to corrupt an adjacent IOKit user-client object (e.g. an
   `AGXCommandQueue`), redirecting its vtable to a fake / self-referential
   object.
5. Drive the fake object through an `OSSerializer::serialize`-style call gadget
   invoking a small memmove wrapper with two controlled arguments.
6. Alternate argument ordering to get both arbitrary kernel read and write, then
   build a stable kernel memory R/W (and live introspection) primitive.

## Detection

- Historical iOS bug (fixed in iOS 10.2.1). On-device: repeated thread
  faults/exceptions and Mach exception-port churn from a single app; crash logs
  referencing IOKit user clients (AGX) or `ipc_kmsg`.
- MDM/telemetry: devices running end-of-life iOS < 10.2.1; jailbreak indicators
  / unexpected task-port acquisition.
- Crash-reporter spikes (the technique relies on deliberate controlled crashes).
- Anomalous use of low-level mach traps / voucher APIs from non-system apps.
- Post-exploitation signs: unsigned code execution, sandbox escapes, persistence
  artifacts.

## Mitigation

- Apply Apple's fix (patched in iOS 10.2.1 / corresponding macOS update) — size
  validation now uses the capped value.
- Keep devices on current iOS/macOS; retire EOL OS versions via MDM enforcement.
- Platform defenses that blunt the technique: zone/`kalloc` hardening, `ipc_kmsg`
  integrity checks, and PAC / KTRR / KPP on capable hardware to resist
  vtable/pointer hijack.
- Restrict / limit untrusted app installation; rely on app review and
  sandboxing.

## References

- [Exception-oriented exploitation on iOS (CVE-2017-2370) — Project Zero (Ian Beer)](https://projectzero.google/2017/04/exception-oriented-exploitation-on-ios.html)
