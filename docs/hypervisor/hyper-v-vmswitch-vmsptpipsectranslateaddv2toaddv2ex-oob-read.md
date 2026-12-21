# Hyper-V vmswitch VmsPtpIpsecTranslateAddv2toAddv2Ex OOB read
> Guest-controlled IPsec offload OID request drives an out-of-bounds read in vmswitch.sys, crashing the root partition from a child VM.

## Mechanism

!!! note "Bug class and isolation boundary"
    This is an **out-of-bounds read (OOBR)** in the Hyper-V virtual switch
    driver (`vmswitch.sys`), reachable from a guest (child) partition.
    `vmswitch` exposes a paravirtualized NIC to guests over **VMBus**. The
    guest sends NDIS **OID requests** (object identifier requests) that the
    host-side virtual switch parses and forwards to the underlying miniport.
    OID requests cover offload features such as hardware checksum, RSS, and
    **IPsec task offload**.

    `VmsPtpIpsecTranslateAddv2toAddv2Ex` translates a guest-supplied IPsec
    "SA add" structure (the `ADDv2` form) into the extended (`ADDv2Ex`) form
    consumed internally. The function trusts an embedded length / count field
    inside the guest buffer and walks the structure accordingly. Because the
    declared length is **not validated against the actual size of the buffer
    the guest provided**, the parse loop reads past the end of the allocation.

    The reason it crosses the **VM isolation boundary** is that the
    untrusted OID payload originates in the child partition but is parsed by
    kernel code running in the **root (host) partition**. A guest that controls
    the IPsec offload descriptor can therefore force the host kernel to
    dereference memory outside the intended bounds — a read primitive on the
    host, controlled from the guest.

!!! warning "Read vs. write"
    The disclosed impact is a **bug check (DoS)** of the host from a guest, not
    a documented host code-execution chain. Out-of-bounds *reads* in OID
    handlers are most reliably weaponized as crashes / information probing;
    treat any escalation beyond DoS as unverified for this specific function.

## Walkthrough

The conceptual reproduction path mirrors the public catalog entry: send a
malformed IPsec offload OID over VMBus so the translate routine over-reads.

1. From the guest, open the synthetic NIC's control channel and issue an OID
   set request targeting the IPsec offload path (the OID that maps to the
   `IPSEC_OFFLOAD_V2_ADD_SA` family handled by `VmsPtpIpsecTranslate*`).

2. Craft the `ADDv2` payload so an embedded length/SA-entry field claims more
   data than the buffer actually contains:

```c
// Illustrative shape of the guest-controlled offload descriptor.
// The host's VmsPtpIpsecTranslateAddv2toAddv2Ex trusts a length/count
// field and copies/walks that many bytes from a shorter allocation.
struct ipsec_offload_addv2 {
    uint32_t  declared_length;   // attacker-controlled, > real buffer
    uint32_t  num_sa;            // attacker-controlled entry count
    uint8_t   sa_data[];         // far smaller than declared_length implies
};
```

3. The host parses the descriptor; the over-large length steers the read
   past the allocation. If the adjacent page is unmapped, the host bug checks.

??? example "Expected host-side observable"
    ```
    *** Fatal System Error
    DRIVER_IRQL_NOT_LESS_OR_EQUAL  (or)  KMODE_EXCEPTION_NOT_HANDLED
    Faulting module: vmswitch.sys
    Faulting routine: VmsPtpIpsecTranslateAddv2toAddv2Ex
    Access type: read, address near a page boundary
    ```

This is a conceptual path only; no weaponized end-to-end escape is provided.
The exact offsets and field names are not asserted here beyond the
publicly catalogued function name and OID family.

## Detection

- **Host bug checks** whose stack/faulting module is `vmswitch.sys`, especially
  with a faulting address adjacent to a page boundary during OID processing.
- **Hyper-V-VmSwitch** operational event log entries around the time of a guest
  NIC error or host crash (port/OID failure events).
- VMBus / NDIS telemetry showing a guest emitting **IPsec offload OID requests
  with oversized length fields** — unusual for normal guests that do not use
  IPsec task offload.
- Repeated guest-induced host crashes from one VM is a strong tampering signal.

## Mitigation

- **Apply Microsoft's patch.** This OOBR was addressed in the Hyper-V vmswitch
  security update (catalogued as CVE-2016-0690, shipped in the MS16-045
  Hyper-V bulletin). Patched code validates the declared length/count against
  the actual request size before translating the IPsec structure.
- Where IPsec task offload is not required, disabling NIC offload features
  reduces exposure of this code path.
- Restrict which workloads run as untrusted guests on a host; an attacker needs
  only guest-level code to reach the OID path.

## References

- [Hyper-V Researches History (gerhart01/Hyper-V-Internals) — catalog of vmswitch OOBR functions and CVEs](https://github.com/gerhart01/Hyper-V-Internals/blob/master/HyperResearchesHistory.md)
- [Akamai / SafeBreach — Critical Hyper-V vmswitch vulnerability background (OID request validation class)](https://www.akamai.com/blog/security/critical-vulnerability-in-hyper-v-allowed-attackers-to-exploit-azure)
- [Blue Frost Security — Microsoft Hyper-V: Multiple Vulnerabilities in vmswitch.sys (advisory BFS-SA-2021-001)](https://labs.bluefrostsecurity.de/advisories/bfs-sa-2021-001/)
