# bhyve XHCI USB heap out-of-bounds write (CVE-2024-32668)

> Insufficient boundary validation in bhyve's emulated XHCI USB controller lets caller/guest-controlled data be written past a heap allocation in the host `bhyve` process.

## Mechanism

!!! note "Why the boundary breaks"
    bhyve emulates an **XHCI USB controller** (e.g. a USB tablet) entirely in the
    host userspace `bhyve` process. The guest drives that controller by placing
    USB transfer descriptors/requests in shared memory; the host walks them and
    copies data into heap buffers. The flaw: an **insufficient boundary
    validation in the USB code could lead to an out-of-bounds write on the heap,
    with data controlled by the caller** (FreeBSD-SA-24:12). Because the guest
    supplies the length/offset fields of those requests and the host does not
    fully validate them, a malicious guest steers a write beyond a host heap
    allocation. The crossed invariant is the same one every emulated device must
    uphold: *guest-supplied lengths and offsets must be range-checked before they
    index host buffers.* Corruption lands in the host process → potential host
    code execution.

## Walkthrough

Conceptual trigger path from the advisory; illustrative, not weaponized.

1. Host runs a guest with an emulated XHCI device:

   ```sh
   bhyve -s 0,hostbridge -s 7,xhci,tablet \
         -s 31,lpc -m 2G -c 2 vm0
   ```

2. Privileged guest software programs the XHCI controller's transfer rings with
   a crafted USB request whose length/offset exceeds the target heap buffer and
   is **not validated** by the host model.

3. The host copies caller-controlled bytes past the allocation → heap OOB write
   in `bhyve`, corrupting adjacent heap metadata/objects.

??? example "Advisory impact text"
    > "An insufficient boundary validation in the USB code could lead to an
    > out-of-bounds write on the heap, with data controlled by the caller ...
    > A malicious, privileged software running in a guest VM can ... overwrite
    > heap memory, possibly leading to code execution on the host."
    > — FreeBSD-SA-24:12.bhyve

## Detection

- **Host-side:** `bhyve` crash during guest USB activity; ASan/heap-guard pages
  flag the OOB write in the XHCI/USB handling path; allocator integrity checks
  (e.g. detect corrupted chunk headers).
- **Behavioral:** A guest issuing XHCI transfer descriptors with oversized or
  malformed length fields is anomalous.

## Mitigation

- **Patch:** Apply FreeBSD-SA-24:12.bhyve (corrected 2024-09-04 across
  13.3/13.4/14.0/14.1); the fix adds the missing boundary checks.
- **Configuration workaround:** Guests configured **without** an XHCI device
  (`-s xhci,...` absent) are unaffected — remove emulated USB if not needed.
- **Defense in depth:** Capsicum sandboxing constrains the device-model process.

## References

- [FreeBSD-SA-24:12.bhyve](https://www.freebsd.org/security/advisories/FreeBSD-SA-24:12.bhyve.asc)
- [NVD — CVE-2024-32668](https://nvd.nist.gov/vuln/detail/CVE-2024-32668)
