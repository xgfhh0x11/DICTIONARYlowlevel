# VMware ESXi ACPI TOCTOU OOB read info leak (CVE-2020-3981)

> A time-of-check/time-of-use double-fetch in VMware's ACPI device emulation lets a guest grow a table length between reads, driving an out-of-bounds read that leaks vmx-process memory.

## Mechanism

!!! note "Bug class: double-fetch TOCTOU over a guest-controlled ACPI table length"
    VMware presents ACPI tables to the guest, and parts of that table data sit
    in **guest-accessible memory**. When the host (`vmx`) processes a table — for
    example recomputing a checksum — it reads the table's `length` field to know
    how many bytes to walk. The vulnerability is that the host reads `length`
    more than once and does not treat the value as immutable: it validates a
    mapping/size using one read, then re-reads `length` from guest memory when
    iterating.

    Because the guest can write that field **between the two reads**, it is a
    **double-fetch TOCTOU**. The guest validates with a small length, then
    enlarges it so the checksum loop walks past the end of the validated region
    into adjacent host heap memory — an **out-of-bounds read**. By observing how
    the recomputed checksum changes, the guest infers the out-of-range bytes,
    leaking hypervisor heap contents.

    The invariant violated is the same as in all double-fetch bugs: *a size used
    to bound a memory walk must be snapshotted once and the same snapshot used
    for both validation and iteration.* Re-reading mutable guest memory breaks
    the relationship between the checked bound and the used bound. Impact is
    information disclosure only (no write), but it is enough to defeat ASLR and
    seed a larger escape chain.

## Walkthrough

High-level reconstruction from the public ZDI write-up and VMSA-2020-0023. No
offsets or exploit code.

1. The guest places ACPI table data, including a controllable `length` field,
   in guest memory that the `vmx` process will parse.
2. The host validates the table region/mapping using a first read of `length`
   (time-of-check).
3. The guest enlarges `length` after that check (a racing write from another
   guest context).
4. The host's checksum routine re-reads `length` (time-of-use) and iterates
   over the now-larger range, reading host heap bytes beyond the table.
5. The guest distinguishes the resulting checksum values to recover the
   out-of-bounds bytes, repeating to walk host memory byte-by-byte.

??? example "Conceptual double-fetch (illustrative)"
    ```text
    len1 = read(table.length)         // time-of-check: validate mapping
    ...                                // <-- guest grows table.length here
    for i in 0..read(table.length):   // time-of-use: re-read -> larger
        sum += host_mem[base + i]      // OOB read past the table
    leak <- infer bytes from sum
    ```

!!! warning
    A checksum/parity result is a side channel: even without copying bytes back
    to the guest, the guest can reconstruct host memory from how a derived value
    changes.

## Detection

- **No reliable crash signal**: the OOB read is bounded by the leak loop and
  usually does not panic `vmx`, so do not rely on core dumps. Hunt behaviorally.
- **Behavioral signal**: a guest repeatedly rewriting ACPI table memory and
  re-triggering ACPI re-evaluation (many small mutations of the same `length`
  field) is anomalous; legitimate guests do not churn ACPI tables this way.
- **vmware.log / ESXi vmkernel logs**: watch for ACPI device-model warnings,
  assertion messages, or unusual `vmx` CPU consumption tied to ACPI handling.
- **EDR / host telemetry**: a single VM driving sustained `vmx` activity around
  ACPI/firmware emulation, especially as a precursor to other exploit behavior.

## Mitigation

- **Patch** to the fixed builds from VMSA-2020-0023:
  - ESXi 6.5: `ESXi650-202007101-SG` (build 16901156)
  - ESXi 6.7: `ESXi670-202008101-SG` (build 16773714)
  - ESXi 7.0: `ESXi_7.0.1-0.0.16850804`
  - Workstation 15.x: upgrade to the fixed 15.5.x line
  - Fusion 11.x: **11.5.6**
- **OS/compiler defense**: the durable fix is single-fetch — copy the ACPI
  `length` into a local once, validate it, and use only that local for the
  bounds of the walk, never re-reading guest memory inside the loop.
- **Reduce attack surface**: keep guests on patched hypervisor builds; the ACPI
  device is not optional, so patching (not hardware removal) is the primary
  control here.

## References

- [Zero Day Initiative: Detailing Two VMware Workstation TOCTOU Vulnerabilities](https://www.thezdi.com/blog/2020/10/22/detailing-two-vmware-workstation-toctou-vulnerabilities)
- [Rapid7: VMSA-2020-0023 (CVE-2020-3981)](https://www.rapid7.com/db/vulnerabilities/vmsa-2020-0023-cve-2020-3981/)
- [NVD: CVE-2020-3981](https://nvd.nist.gov/vuln/detail/CVE-2020-3981)
