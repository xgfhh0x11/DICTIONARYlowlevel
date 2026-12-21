# QEMU qemu-img info json OOB write (CVE-2024-4467)

> A crafted qcow2 image whose external-data-file name is a `json:{}` block-device descriptor makes `qemu-img info` open it as a nested block device, enabling DoS and read/write of an existing host file.

## Mechanism

!!! note "Why the boundary breaks"
    `qemu-img info` is *assumed* to merely inspect image metadata without ever
    opening attacker-chosen host resources. A qcow2 image can name an **external
    data file** (the `data_file` header extension). QEMU interprets that field as
    a full block-device specifier, so an attacker can set it to a
    `json:{...}` descriptor that names an arbitrary openable host file/device.
    The crossed invariant: *a read-only "inspect" operation must not let
    untrusted image metadata designate which host file is opened*. NVD classes
    it CWE-787 (out-of-bounds write); the load-bearing flaw is untrusted-filename
    → arbitrary block-device interpretation, so a supposedly read-only inspection
    can read or write an existing host file. No guest is required — this hits any
    image-intake tooling (cloud/CI pipelines that run `qemu-img info` on uploads).

## Walkthrough

Conceptual, drawn from the public advisory; not a working exploit.

1. Attacker supplies a qcow2 image whose external-data-file name is crafted as a
   `json:{ ... }` block-device descriptor pointing at a host path.

   ```
   # Conceptual: data_file string is a json: block-device spec, not a plain name
   qemu-img info malicious.qcow2
   ```

2. `qemu-img info` parses the qcow2 metadata and opens the external data file as
   a nested block device per the embedded JSON.

3. The inspection path now touches an attacker-named host file → denial of
   service or read/write of an existing host file, outside the intended
   metadata-only behavior.

## Detection

- **Host-side:** Audit `qemu-img` invocations in image-intake pipelines; a
  `qemu-img info` that opens unexpected host paths or block devices is anomalous.
- **Telemetry:** File-access / `open()` auditing on the service account running
  `qemu-img` showing accesses outside the image file itself.
- **Image scanning:** Flag qcow2 images whose `data_file` header contains a
  `json:` prefix prior to processing.

## Mitigation

- **Patch:** Fixed in QEMU before 9.1.0; distributed via Red Hat errata
  (RHSA-2024:4276/4277/4278/4420). The `info` path no longer opens the external
  data file as an arbitrary block-device spec.
- **Hardening:** Run image-intake tooling unprivileged and sandboxed; never run
  `qemu-img` on untrusted images as a privileged user.
- **Defense in depth:** Use `--image-opts` / explicit allowlisting and avoid
  passing untrusted strings to block-device backends.

## References

- [NVD — CVE-2024-4467](https://nvd.nist.gov/vuln/detail/cve-2024-4467)
- [Red Hat — CVE-2024-4467](https://access.redhat.com/security/cve/cve-2024-4467)
