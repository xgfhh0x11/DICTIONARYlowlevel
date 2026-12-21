# Xen iTLB-multihit machine check (CVE-2018-12207)

> Xen XSA-304 / CVE-2018-12207: a malicious HVM/PVH guest abuses an Intel iTLB-multihit erratum — changing the page size of an executable mapping without a TLB invalidation — to force an uncorrectable machine check that crashes the host (DoS).

## Mechanism

!!! note
    The security boundary here is **host availability under hardware faults**.
    x86 architecturally permits modifying a page-table entry without an
    intervening TLB invalidation in certain corner cases. On vulnerable Intel
    Core CPUs (Nehalem onward) this corner case — an instruction fetch hitting a
    page whose size changed (e.g. a 4K and a 2M/1G translation for the same linear
    address coexisting in the iTLB) — does not merely fault; it raises an
    **uncorrectable machine-check exception (MCE)**, taking the whole physical
    core (and host) down. Because Xen lets HVM/PVH guests control their own
    second-level (EPT/HAP) mappings, a guest can intentionally create the
    page-size-change-without-flush condition on an **executable** superpage and
    trigger the erratum.

The invariant crossed is that a guest's manipulation of its own nested page
tables should never be able to halt the host. The fix removes the guest's ability
to reach the faulting condition by denying executable superpages.

## Walkthrough

Public reference: Xen Security Advisory 304 and NVD CVE-2018-12207. Conceptual
path only (the advisory states the class):

1. From an HVM/PVH guest, establish an executable mapping backed by a HAP
   superpage (2 MiB / 1 GiB).
2. Change the effective page size for that linear region without performing the
   architecturally-optional TLB invalidation, leaving conflicting iTLB entries.
3. Execute from the affected region; on vulnerable Intel hardware the iTLB
   multi-hit raises an uncorrectable MCE.
4. The host core enters an error state and the hypervisor crashes — denial of
   service for all tenants on that machine.

!!! warning
    Historical, patched hardware/software issue documented for the bug class.
    Conceptual only — no offsets or exploit layout.

## Detection

- Unexpected host machine-check (`#MC`) events / hypervisor crash logs correlated
  with a single guest's activity, especially on Nehalem-era Intel cores.
- Hypervisor log line `Disabling executable EPT superpages due to CVE-2018-12207`
  indicates the mitigation engaged on vulnerable hardware.
- Telemetry: guests repeatedly remapping executable regions and forcing page-size
  changes; MCE rate spikes on a host with no failing DIMMs.

## Mitigation

- Apply XSA-304 patches: Xen disables executable EPT/HAP superpages by default on
  vulnerable hardware (splits to 4K), neutralising the erratum.
- Boot options: `hap_2mb=0 hap_1gb=0` to disable HAP superpages; `hap=0` to force
  shadow paging (significant performance cost); `ept=exec-sp` only re-enables the
  unsafe behaviour in fully trusted environments.
- Apply the corresponding Intel microcode / OS updates for the iTLB-multihit
  erratum. Run only PV guests if HVM/PVH cannot be trusted.

## References

- Xen Security Advisory 304, "Unlimited Xen heap consumption / x86: Machine check
  error on page size change", <https://xenbits.xen.org/xsa/advisory-304.html>
- NVD, CVE-2018-12207, <https://nvd.nist.gov/vuln/detail/CVE-2018-12207>
