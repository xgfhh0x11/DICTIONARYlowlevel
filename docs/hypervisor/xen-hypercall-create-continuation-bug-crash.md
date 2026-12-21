# Xen hypercall_create_continuation BUG() crash (CVE-2019-18420)

> A malformed format specifier passed to the variadic `hypercall_create_continuation()` (reachable via `VCPUOP_initialise`) triggers `BUG()`, crashing the hypervisor.

## Mechanism

!!! note "Bug class / invariant"
    `hypercall_create_continuation()` is a variadic helper that uses a printf-style
    format string to marshal a hypercall's arguments when it must be restarted
    (preempted). A guest-reachable path (`VCPUOP_initialise` on x86 PV) could cause
    an **unexpected/unsupported format character** to be processed, and the
    error handling invoked **`BUG()` instead of a graceful failure**. The invariant
    violated is the same defensive principle as XSA-255: **guest-reachable error
    states must not be asserted**. The guest deterministically crashes the host.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-296.

1. An x86 PV guest invokes the affected hypercall continuation path
   (via `VCPUOP_initialise`) under conditions producing a bad format character.
2. `hypercall_create_continuation()` hits its unsupported-specifier branch.
3. `BUG()` fires, panicking the hypervisor — a system-wide DoS.

## Detection

- PV guests issuing unusual `VCPUOP_initialise` patterns.
- Hypervisor panics referencing `hypercall_create_continuation` / `BUG()`.

## Mitigation

- **Apply the XSA-296 patch** (Xen 4.6+; `xsa296.patch` for 4.9+, `xsa296-4.8.patch`
  for 4.7–4.8). No workaround exists.
- Mitigation by surface reduction: run only HVM/PVH guests (only x86 PV can reach
  this path).

## References

- [Xen Security Advisory XSA-296](https://xenbits.xen.org/xsa/advisory-296.html)
- [NVD: CVE-2019-18420](https://nvd.nist.gov/vuln/detail/CVE-2019-18420)
