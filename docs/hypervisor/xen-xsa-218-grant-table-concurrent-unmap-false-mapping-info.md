# Xen XSA-218 grant-table concurrent unmap false mapping info leak

> Xen XSA-218 (CVE-2017-10913 / CVE-2017-10914): races in the grant-table unmap code — concurrent unmaps of a doubly-mapped grant report "no further mappings" too early (cross-domain info leak), and can double-free a maptrack entry (DoS).

## Mechanism

!!! note
    Xen grant tables let one domain share pages with another; `grant_ref_t`
    capabilities are mapped/unmapped via `GNTTABOP_map_grant_ref` /
    `GNTTABOP_unmap_grant_ref`. The isolation invariant is that the frontend is
    only told its page has "no further mappings" once **all** grantee mappings are
    truly gone, and that maptrack bookkeeping is freed exactly once. XSA-218 is a
    pair of TOCTOU/concurrency bugs in unmap:
    - **CVE-2017-10913 (false mapping info):** when a grant is mapped twice and
      the two unmaps run concurrently, the frontend "may be informed that the page
      had no further mappings when the first call completed rather than when the
      second call completed." The frontend reuses the page as private while a
      malicious backend "may still read and write memory the frontend thought was
      its own again" — a cross-domain info-disclosure / privilege channel.
    - **CVE-2017-10914 (maptrack double-free):** racing unmaps free a maptrack
      entry twice, causing maptrack entries to be re-used (leaked refcounts, DoS);
      info leak / host privilege escalation "cannot be ruled out".

Grant-table fundamentals are in [Xen PV hypercalls](xen-pv-hypercalls.md).

## Walkthrough

Public reference: Xen Security Advisory 218 and NVD (CVE-2017-10913 /
CVE-2017-10914). Conceptual path (illustrative; advisory states the class):

1. Map a single grant reference **twice**.
2. Issue two concurrent `GNTTABOP_unmap_grant_ref` operations across vCPUs so the
   unmap accounting / maptrack free path interleaves.
3. The race window produces either a premature "no further mappings" notification
   (10913) or a double-free of the maptrack slot (10914).

Expected observable: grant reference-count inconsistencies and maptrack free-list
anomalies in hypervisor logs, correlated with concurrent unmap hypercalls on the
same grant ref.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.

## Detection

- Monitor concurrent grant-unmap hypercalls targeting the same grant ref from
  multiple vCPUs of a domain.
- Watch for maptrack free-list anomalies / reuse and grant reference-count
  inconsistencies.

## Mitigation

- Apply the XSA-218 patch set (per-version for xen-unstable and 4.5.x–4.8.x).
  Advisory: "all Xen versions"; affects both x86 (PV and HVM) and ARM. Qubes
  addressed it via QSB-031. No mitigation without the patch.

## References

- Xen Security Advisory 218, "Races in the grant table unmap code",
  <https://xenbits.xen.org/xsa/advisory-218.html>
