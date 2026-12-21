# Xen non-atomic EPT PTE modification race (CVE-2020-15567)

> Xen XSA-328 / CVE-2020-15567: Xen modifies live Intel EPT page-table entries with a series of non-atomic bitfield writes, transiently exposing a partially-written PTE to hardware that a guest may race to exploit — DoS, data corruption, or privilege escalation.

## Mechanism

!!! note
    An EPT PTE is a single architectural word, but the C code updated it as
    **several non-atomic bitfield writes**. Whether those writes coalesce into one
    store depends on compiler optimisation. The invariant is that hardware must
    only ever observe a fully-formed, valid EPT entry. XSA-328 is a
    **non-atomic update / TOCTOU race**: between the partial writes, another vCPU
    (or the page-walking hardware) can observe a half-updated PTE that maps the
    wrong frame or wrong permissions. A guest that races this window can read/write
    memory it should not, corrupt data, or crash the host.

The boundary crossed is EPT-enforced guest/host memory isolation, broken by a
transient inconsistent page-table entry.

## Walkthrough

Public reference: Xen Security Advisory 328 and NVD CVE-2020-15567. Conceptual
path (advisory states the class):

1. On an Intel host using HAP/nested paging, drive operations that cause Xen to
   rewrite a live EPT entry via its non-atomic bitfield path.
2. From a second vCPU, repeatedly access the linear region mapped by that entry,
   racing the partial-write window.
3. Catch a partially-written PTE that grants unintended access; leverage it for
   data corruption / disclosure / DoS.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.
    Exploitability is compiler- and timing-dependent.

## Detection

- EPT violations / unexpected guest crashes or data corruption on Intel HAP
  systems under heavy concurrent vCPU memory pressure.
- Difficult to detect at runtime; primarily addressed by patching. Watch for
  guests stressing EPT remapping concurrently across vCPUs.

## Mitigation

- Apply `xsa328-1.patch` / `xsa328-2.patch` (Xen 4.9.x–4.13.x and unstable),
  which make the EPT PTE update atomic.
- Workarounds: run only PV guests, or switch HVM/PVH guests to shadow paging with
  `hap=0`.
- Affected: Intel only (AMD/Arm unaffected); HVM/PVH guests with nested paging.

## References

- Xen Security Advisory 328, "Non-atomic modification of live EPT PTE",
  <https://xenbits.xen.org/xsa/advisory-328.html>
- NVD, CVE-2020-15567, <https://nvd.nist.gov/vuln/detail/CVE-2020-15567>
