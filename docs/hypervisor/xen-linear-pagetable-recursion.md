# Xen linear pagetable recursion (CVE-2017-15595)

> Xen XSA-240 / CVE-2017-15595: an x86 PV guest stacks many layers of same-level "linear" page tables so that hypervisor teardown recurses deeply, overflowing the Xen stack and crashing the host (DoS; privesc/info-leak not excluded).

## Mechanism

!!! note
    PV guests author their own page tables, validated by Xen. "Linear page
    tables" are entries where a pagetable references another pagetable of the
    same or higher level — a legitimate but rarely-used feature (NetBSD, Netware
    use it; Linux/MiniOS do not). The isolation invariant is that page-type
    validation and teardown must terminate in bounded work and bounded stack.
    XSA-240 is a **missing-restriction recursion bug**: Xen failed to limit the
    number of stacked same-level linear pagetable layers. During de-validation
    (`put_page_type` / table teardown) each layer recurses; with sufficiently many
    layers the recursion overflows Xen's hypervisor stack, crashing the host.

The boundary crossed is hypervisor stack integrity / availability: guest-chosen
pagetable topology drives unbounded native recursion in the hypervisor.

## Walkthrough

Public reference: Xen Security Advisory 240 and NVD CVE-2017-15595. Conceptual
path (advisory states the class):

1. As a PV guest, construct a chain of page tables that reference one another at
   the same level (linear pagetables), nesting many layers deep.
2. Trigger validation / teardown of the chain (e.g. by pinning/unpinning or
   tearing down the address space).
3. Xen recurses through each linear-pagetable layer; deep nesting overflows the
   hypervisor stack.
4. The hypervisor crashes — denial of service for the whole host.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.

## Detection

- Hypervisor crashes / stack-overflow panics correlated with a single PV guest's
  pagetable operations.
- Monitoring for PV guests that build deeply self-referential (linear) pagetable
  chains; integrity/anomaly alerts on unusual pagetable topologies.

## Mitigation

- Apply XSA-240 patches. An optional follow-up disables linear pagetables by
  default; control via `pv-linear-pt=true|false` (later `CONFIG_PV_LINEAR_PT`).
- Affected: all Xen from 3.2, x86 PV guests only (HVM/PVH and ARM unaffected).
- Run only HVM/PVH guests for untrusted tenants; if PV is required, prefer guest
  kernels that do not use linear pagetables and disable the feature.

## References

- Xen Security Advisory 240, "Unlimited recursion in linear pagetable de-typing",
  <https://xenbits.xen.org/xsa/advisory-240.html>
- NVD, CVE-2017-15595, <https://nvd.nist.gov/vuln/detail/CVE-2017-15595>
