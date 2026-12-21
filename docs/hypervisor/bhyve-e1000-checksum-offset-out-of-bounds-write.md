# bhyve E1000 checksum-offset out-of-bounds write (CVE-2022-23087)

> A guest-controlled, unvalidated checksum offset in bhyve's emulated Intel e1000 NIC writes past an on-stack header buffer in the host `bhyve` process — a guest-to-host memory-corruption primitive.

## Mechanism

!!! note "Why the boundary breaks"
    In bhyve, PCI device models (including the `e1000`/Intel 82545 NIC) are
    emulated **in the host userspace `bhyve` process**, not by the guest. When
    the guest's emulated NIC is asked to transmit a packet with checksum
    offload, the device model builds a modified copy of the packet header in an
    **on-stack buffer** and writes the computed checksum at a guest-specified
    offset. The flaw: that offset was **used without bounds validation for
    certain packet types**. Because the buffer lives in host memory and the
    offset is guest-controlled, a malicious guest can steer a write outside the
    buffer. The isolation invariant a hypervisor relies on — *guest input must
    never be trusted as a host memory index* — is violated, so corruption lands
    in the `bhyve` process and "possibly leads to code execution in the host
    context" (per FreeBSD-SA-22:05).

## Walkthrough

This reconstructs the conceptual trigger path from the public advisory; it is
illustrative, not a weaponized end-to-end escape.

1. Host runs a guest with an emulated e1000 NIC:

   ```sh
   bhyve -s 0,hostbridge -s 3,e1000,tap0 \
         -s 31,lpc -l com1,stdio -c 2 -m 2G vm0
   ```

2. Inside the guest, a privileged actor programs the emulated NIC's TX
   descriptor ring to transmit a packet **with checksum offload enabled**,
   choosing a packet type whose checksum offset the device model does not
   range-check, and supplies an **out-of-range offset**.

3. The host e1000 model copies the header into its on-stack buffer and writes
   the checksum at `header + offset`. With `offset` past the buffer end, the
   host process performs an out-of-bounds write with guest-influenced position.

??? example "Advisory impact text"
    > "the e1000 device emulation used a guest-provided value to specify the
    > checksum offset in an on-stack buffer. The offset was not validated for
    > certain packet types. ... a misbehaving guest could overwrite memory in
    > the bhyve process on the host, possibly leading to code execution in the
    > host context." — FreeBSD-SA-22:05.bhyve

## Detection

- **Host-side crash signal:** `bhyve` process aborts/segfaults during guest
  network TX; stack-smashing canaries or ASan (on instrumented builds) flag the
  OOB write at the e1000 checksum path.
- **Behavioral:** A guest issuing TX descriptors with malformed checksum offload
  parameters for unusual packet types is anomalous; NIC offload telemetry or a
  modified device model logging the offset can surface it.

## Mitigation

- **Patch:** Apply FreeBSD-SA-22:05.bhyve (corrected April 2022 across 12.x/13.x);
  the fix validates the guest-supplied checksum offset for the affected packet
  types before writing.
- **Configuration workaround:** Only the `e1000` model is affected — switch the
  guest to `virtio-net`, which does not have this code path.
- **Defense in depth:** bhyve runs device models inside a Capsicum sandbox,
  which constrains (but does not eliminate) the post-corruption blast radius.

## References

- [FreeBSD-SA-22:05.bhyve](https://www.freebsd.org/security/advisories/FreeBSD-SA-22:05.bhyve.asc)
- [NVD — CVE-2022-23087](https://nvd.nist.gov/vuln/detail/CVE-2022-23087)
