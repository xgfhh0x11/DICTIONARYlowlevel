# Samsung NPU/driver privesc (CVE-2023-32837)

> An out-of-bounds read/write in a MediaTek kernel driver, analysed by Project Zero, where struct members in an array are accessed past bounds — a "patch gap" bug that stayed live on some devices long after a partial fix.

!!! note "Attribution caveat"
    This CVE (CVE-2023-32837) is a **MediaTek** driver issue, documented by Seth Jenkins
    of Google Project Zero in *Driving forward in Android drivers* (June 2024). It is
    sometimes filed under broad "Samsung/MediaTek driver LPE" aliases, but the affected
    code is MediaTek's, not Samsung's NPU. The note below describes what the primary
    source actually says.

## Mechanism

!!! note
    The bug is a textbook out-of-bounds access in an **array of structs**: an index is not
    correctly bounded, so the driver reads and writes struct members at attacker-influenced
    offsets in the kernel `.data` region. Because several different members of the struct
    are accessed and modified, there are multiple candidate exploitation paths — which also
    makes any single one significantly harder to drive to completion.

    Coverity static analysis originally flagged the issue, and MediaTek applied a partial
    fix in some kernel trees in July 2021 — but, from the commit message, the **security**
    impact was apparently not recognized at the time, so the fix did not propagate
    everywhere.

## Walkthrough

The Project Zero analysis targets the OOB **write** and builds toward a constrained but
useful primitive:

```text
uncontrolled OOB read/write in kernel .data (array-of-structs index not bounded)
    -> shape into: a racy write of NULL bytes
       at a predetermined offset in a kernel task stack
       used by an attacker-controlled process
```

The "racy write of null bytes at a predetermined offset in a kernel task stack" is the
core engineered primitive. The write-up is candid that this particular vulnerability did
not, on its own, yield a clean end-to-end exploit chain — the multiplicity of struct
members touched made stable exploitation hard.

!!! warning "Patch gap is the real lesson"
    The same driver was fixed in some MediaTek kernel trees but left vulnerable in others.
    Concretely: the Asus ROG 6D (kernel 5.10) had received the patch, while the otherwise
    fully patched and security-supported Xiaomi 11T (kernel 4.14) had **not**. A bug being
    "fixed upstream" does not mean it is fixed on shipping devices.

## Detection

- The defensive takeaway here is supply-chain/patch-management, not a runtime signature:
  track which kernel branch a device actually ships and whether driver fixes have been
  back-ported, rather than assuming a CVE is closed everywhere once any tree is patched.

## Mitigation

- Apply the MediaTek driver fix on **every** affected kernel tree (4.14, 5.10, etc.), not
  just the ones that picked it up in July 2021.
- Treat Coverity/static-analysis findings in security-relevant drivers as potential
  security issues and propagate them across all maintained branches.

## References

- [Driving forward in Android drivers (Google Project Zero, Seth Jenkins, June 2024)](https://projectzero.google/2024/06/driving-forward-in-android-drivers.html)
- [CVE-2023-32837 detail (NVD)](https://nvd.nist.gov/vuln/detail/cve-2023-32837)
