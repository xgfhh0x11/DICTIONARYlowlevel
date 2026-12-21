# Xen grant v2-to-v1 BUG() host crash (CVE-2018-7541)

> Switching a domain's grant table from v2 to v1 frees the v2 status pages but checks for outstanding mappings via `BUG()` instead of returning an error — a guest-triggerable hypervisor crash (and, on old versions, a UAF).

## Mechanism

!!! note "Bug class / invariant"
    Grant tables have v1 and v2 ABIs; v2 adds separate *status* pages. When a guest
    switches v2→v1, Xen must free the status pages — but only if they are not still
    mapped. The code expressed this precondition as an internal **`BUG()`
    assertion rather than a graceful error return** to the guest. The invariant
    violated is that **guest-reachable error conditions must be returned as errors,
    never asserted**. A guest can deterministically hit the assertion to crash the
    host. On very old Xen (4.0–4.2), pages could even be reused while still mapped,
    a use-after-free enabling info disclosure / privilege escalation.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-255.

1. A guest sets up grant v2 status pages and keeps a reference/mapping.
2. It requests a switch back to grant v1.
3. The teardown's mapping check fires `BUG()`, crashing the hypervisor (DoS); on
   pre-4.3 Xen the page may be freed while mapped (UAF).

## Detection

- Guests toggling grant-table version (v2↔v1) abnormally.
- Hypervisor panic logs referencing grant-table teardown / `BUG()`.

## Mitigation

- **Apply the XSA-255 patches** (Xen 4.0+; per-branch patch sets for 4.6–4.10 and
  unstable) which return an error instead of asserting.
- Workaround: disable v2 grant tables on the hypervisor command line (breaks
  v2-dependent guests).

## References

- [Xen Security Advisory XSA-255](https://xenbits.xen.org/xsa/advisory-255.html)
- [NVD: CVE-2018-7541](https://nvd.nist.gov/vuln/detail/CVE-2018-7541)
