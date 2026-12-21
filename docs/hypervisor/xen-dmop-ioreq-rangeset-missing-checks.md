# Xen DMOP IOREQ rangeset missing checks (CVE-2017-15591)

> The DMOP IOREQ-server range-mapping interface failed to verify that a range's start is not greater than its end, letting a device-model domain violate rangeset invariants and crash the host.

## Mechanism

!!! note "Bug class / invariant"
    Device Model Operations (DMOP) let an emulator/stub-domain register I/O and
    memory ranges with an IOREQ server via Xen's `rangeset` facility. Xen's
    rangesets carry an internal invariant that **every range has `start <= end`**.
    The `XEN_DMOP_*_io_range_to_ioreq_server` path did not validate this before
    inserting the guest-/device-model-supplied bounds. Supplying an inverted range
    breaks the rangeset's assumptions, leading to a hypervisor-wide denial of
    service. Only domains that *control* an HVM guest (e.g. a disaggregated/stub
    device model) can reach this path.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-238.

1. A device-model / stub domain calls the DMOP interface to add an I/O or memory
   range to an IOREQ server.
2. It supplies a range whose start exceeds its end.
3. The unchecked insertion corrupts rangeset bookkeeping, producing a system-wide
   DoS.

## Detection

- Audit stub/device-model domains issuing DMOP range registrations with malformed
  (start > end) bounds.
- Host crashes correlated with a disaggregated device-model domain.

## Mitigation

- **Apply the XSA-238 patch** (Xen 4.5+) which validates `start <= end` before
  inserting the range.
- Mitigation: run only PV guests (removes the HVM IOREQ/device-model surface), or
  avoid untrusted disaggregated device models.

## References

- [Xen Security Advisory XSA-238](https://xenbits.xen.org/xsa/advisory-238.html)
- [NVD: CVE-2017-15591](https://nvd.nist.gov/vuln/detail/CVE-2017-15591)
