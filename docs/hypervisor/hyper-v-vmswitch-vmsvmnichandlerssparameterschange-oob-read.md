# Hyper-V vmswitch VmsVmNicHandleRssParametersChange OOB read
> A guest-supplied RSS parameters OID lets the host read out of bounds in vmswitch.sys, bug-checking the root partition from a child VM.

## Mechanism

!!! note "Bug class and isolation boundary"
    This is an **out-of-bounds read (OOBR)** in `vmswitch.sys`, reachable from a
    child partition through an **NDIS OID request** sent over **VMBus**.

    Receive Side Scaling (**RSS**) spreads incoming network packets across
    multiple CPUs using an indirection table and a hash key. A guest configures
    RSS by sending an OID (`OID_GEN_RECEIVE_SCALE_PARAMETERS`) whose payload is
    an `NDIS_RECEIVE_SCALE_PARAMETERS` structure. That structure does not carry
    the RSS key and indirection table inline; instead it carries **offsets and
    lengths** (`HashSecretKeyOffset` / `HashSecretKeySize`,
    `IndirectionTableOffset` / `IndirectionTableSize`) that point elsewhere
    inside the request buffer.

    `VmsVmNicHandleRssParametersChange` consumes these guest-controlled offset
    and size fields to locate the key and indirection table. Because those
    fields are **not validated against the bounds of the request buffer**, an
    attacker can point them past the end of the allocation, causing the host to
    read out of bounds while applying the RSS configuration.

    It crosses the **VM isolation boundary** for the same structural reason as
    the other vmswitch OID bugs: the offsets are authored in the untrusted
    child partition, but they are dereferenced by kernel code in the **root
    (host) partition**. The guest thereby controls a host-side read.

!!! warning "Impact"
    The disclosed effect is an OOBR causing a **guest-to-host bug check (DoS)**.
    Any host code-execution claim for this specific routine is unverified;
    keep that conceptual.

## Walkthrough

Conceptual reproduction path, mirroring the publicly catalogued OOBR:

1. From the guest, issue an OID set request of type
   `OID_GEN_RECEIVE_SCALE_PARAMETERS` to the synthetic NIC over VMBus.

2. Build the RSS parameters so an offset+size pair points beyond the buffer:

```c
// Illustrative shape of the RSS parameters the guest controls.
// vmswitch's VmsVmNicHandleRssParametersChange uses these offset/size
// fields to find the key & indirection table inside the request.
typedef struct _NDIS_RECEIVE_SCALE_PARAMETERS {
    NDIS_OBJECT_HEADER Header;
    USHORT  Flags;
    USHORT  BaseCpuNumber;
    USHORT  HashInformation;
    USHORT  IndirectionTableSize;     // attacker-controlled
    ULONG   IndirectionTableOffset;   // attacker-controlled, beyond buffer
    USHORT  HashSecretKeySize;        // attacker-controlled
    ULONG   HashSecretKeyOffset;      // attacker-controlled, beyond buffer
    // ...
} NDIS_RECEIVE_SCALE_PARAMETERS;
```

3. Set, e.g., `IndirectionTableOffset` so `Offset + Size` exceeds the actual
   request length. The host reads from the implied region; if it is unmapped,
   the root partition bug checks.

??? example "Expected host-side observable"
    ```
    *** Fatal System Error
    Bug check in vmswitch.sys
    Faulting routine: VmsVmNicHandleRssParametersChange
    Access type: read past end of RSS parameters request buffer
    ```

This is a conceptual path only — no novel weaponized chain. Field offsets
beyond the publicly named function and OID are not asserted.

## Detection

- **Host bug checks** with `vmswitch.sys` in the faulting frame during RSS
  configuration / NIC OID handling.
- **Hyper-V-VmSwitch** operational event-log entries correlated with a guest
  NIC reconfiguration immediately preceding a host crash.
- VMBus/NDIS telemetry showing a guest sending `OID_GEN_RECEIVE_SCALE_PARAMETERS`
  requests whose **offset+size fields exceed the request length** — a clear
  out-of-bounds indicator.
- One VM repeatedly inducing host crashes is a strong tampering signal.

## Mitigation

- **Apply Microsoft's patch.** This OOBR is catalogued as CVE-2016-0689 and was
  fixed in the Hyper-V vmswitch security update (MS16-045 Hyper-V bulletin).
  Patched code validates each offset/size pair against the request bounds
  before dereferencing the RSS key and indirection table.
- Keep Hyper-V hosts current on cumulative updates; OID-handling fixes in
  `vmswitch.sys` ship through the normal Windows servicing channel.
- Limit untrusted tenants per host where feasible; only guest-level access is
  required to reach the RSS OID path.

## References

- [Hyper-V Researches History (gerhart01/Hyper-V-Internals) — catalog of vmswitch OOBR functions and CVEs](https://github.com/gerhart01/Hyper-V-Internals/blob/master/HyperResearchesHistory.md)
- [Blue Frost Security — Microsoft Hyper-V: Multiple Vulnerabilities in vmswitch.sys (advisory BFS-SA-2021-001)](https://labs.bluefrostsecurity.de/advisories/bfs-sa-2021-001/)
- [Akamai / SafeBreach — Hyper-V vmswitch OID request validation vulnerability class](https://www.akamai.com/blog/security/critical-vulnerability-in-hyper-v-allowed-attackers-to-exploit-azure)
