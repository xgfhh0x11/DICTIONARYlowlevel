# bhyve XHCI USB out-of-bounds read RCE (CVE-2024-41721)

> Insufficient boundary validation in bhyve's XHCI USB emulation causes a heap out-of-bounds read that can be steered toward an arbitrary write and remote code execution in the host `bhyve` process.

## Mechanism

!!! note "Why the boundary breaks"
    Like its sibling CVE-2024-32668, this bug is in bhyve's host-side **XHCI USB
    controller** emulation. Here the missing validation produces an
    **out-of-bounds read on the heap** (CWE-125): the host model reads beyond a
    heap buffer using guest-controlled bounds. FreeBSD-SA-24:15 notes the OOB
    read "could potentially lead to an arbitrary write and remote code
    execution" — a mis-sized or mis-pointed read can leak adjacent heap state
    and/or feed a subsequent length/pointer used in a write, escalating an
    information-disclosure read into a controlled write. The crossed invariant
    is again *guest-supplied bounds must be validated before indexing host
    buffers*; the device model runs in the host process, so the read/write lands
    in host memory.

## Walkthrough

Conceptual path from the advisory; illustrative, not a weaponized chain.

1. Host runs a guest with an emulated XHCI device:

   ```sh
   bhyve -s 0,hostbridge -s 7,xhci,tablet -s 31,lpc -m 2G -c 2 vm0
   ```

2. Privileged guest software submits crafted XHCI/USB requests whose bounds are
   not validated, causing the host emulation to **read past a heap buffer**.

3. The leaked/misused data — or a length derived from it — drives a later
   operation, which under the advisory can be steered into an
   attacker-influenced **write**, the basis for host RCE.

??? example "Advisory impact text"
    > "An insufficient boundary validation in the USB code could lead to an
    > out-of-bounds read on the heap, which could potentially lead to an
    > arbitrary write and remote code execution." — FreeBSD-SA-24:15.bhyve

## Detection

- **Host-side:** `bhyve` crash or anomalous behavior during guest USB activity;
  ASan flags heap-buffer-overflow (read) in the XHCI path; guard pages catch
  over-reads.
- **Behavioral:** Guest XHCI transfer descriptors with malformed length/offset
  fields, or read patterns probing adjacent host memory, are anomalous.

## Mitigation

- **Patch:** Apply FreeBSD-SA-24:15.bhyve (corrected 2024-09-19: 14.1-p5,
  14.0-p11, 13.4-p1, 13.3-p7); the fix adds boundary validation on the read path.
- **Configuration workaround:** Remove the emulated XHCI device if unneeded.
- **Defense in depth:** Capsicum sandboxing limits the device-model process's
  reach after corruption.

## References

- [FreeBSD-SA-24:15.bhyve](https://www.freebsd.org/security/advisories/FreeBSD-SA-24:15.bhyve.asc)
- [NVD — CVE-2024-41721](https://nvd.nist.gov/vuln/detail/CVE-2024-41721)
