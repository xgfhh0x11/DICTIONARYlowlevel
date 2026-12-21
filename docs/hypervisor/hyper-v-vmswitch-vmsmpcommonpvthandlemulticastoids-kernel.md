# Hyper-V vmswitch VmsMpCommonPvtHandleMulticastOids kernel-pool overflow
> A guest sends RNDIS OID_802_3_MULTICAST_LIST requests whose length is mishandled by vmswitch.sys, copying a few extra bytes past a host non-paged pool buffer — a guest-to-host kernel-pool overflow.

## Mechanism

!!! note
    `vmswitch.sys` (the Hyper-V virtual switch, host kernel) handles guest RNDIS
    OID requests over VMBus. `OID_802_3_MULTICAST_LIST` (`0x01010209`) lets a NIC
    set its multicast address list — a buffer of 6-byte MAC entries. The handler
    `VmsMpCommonPvtHandleMulticastOids` computes the entry **count** by dividing
    the request data length by 6 and **discarding the remainder**.

    The flaw is a state mismatch across two requests. The host allocates a
    non-paged pool buffer (tag `mcMV`, via `ExAllocatePoolWithTag`) sized for the
    *count* derived from the first request, but the subsequent copy uses a length
    that includes the discarded remainder:

    - Request 1: data length `6*N` -> buffer sized for `6*N` bytes.
    - Request 2: data length `6*N + Y` (Y = 1..5) -> `6*N + Y` bytes copied into
      the `6*N`-byte buffer.

    The result is a controlled **1–5 byte overflow** of a host non-paged pool
    allocation. (The vulnerable state — buffer pointer and entry count — is held
    at object offsets `0xEE0` and `0xEE8` in the public analysis.)

    It crosses the isolation boundary because the overflowed allocation and the
    code performing the copy live in the **host kernel** (R0), while the length
    and contents are fully attacker-controlled from inside a guest. A pool
    overflow adjacent to attacker-influenced kernel objects is the classic
    primitive for guest-to-host privilege escalation ("code execution in the
    context of the Host R0," per the public PoC), or at minimum host pool
    corruption / DoS.

!!! warning
    Although small (1–5 bytes), an off-by-a-few non-paged pool overflow is
    exploitable when the adjacent pool chunk header or object can be groomed.
    Microsoft fixed this silently (no CVE assigned) in early Windows Server 2016
    Technical Preview builds.

## Walkthrough

The public PoC (Exploit-DB 39713) issues two crafted RNDIS Set requests for the
multicast OID, the second one slightly longer than a clean multiple of 6.

??? example "Conceptual two-request overflow (from the public PoC)"
    ```text
    OID = 0x01010209   // OID_802_3_MULTICAST_LIST

    Request 1 (sizes the allocation):
        set->oid    = 0x01010209
        extlen      = 16 * 6           // 96 bytes -> count = 16, buffer = 96B

    Request 2 (overflows):
        set->oid    = 0x01010209
        extlen      = (16 * 6) + 5     // 101 bytes copied into the 96B buffer

    Host vmswitch.sys:
        VmsMpCommonPvtHandleMulticastOids
          count  = len / 6             // remainder discarded on alloc sizing
          buf    = ExAllocatePoolWithTag(NonPagedPool/*200h*/, 6*count, 'mcMV')
          memcpy(buf, guest_data, len) // len includes remainder -> +1..5 OOB write
    ```

Expected effect on a vulnerable host: a 1–5 byte write past the `mcMV` non-paged
pool allocation, corrupting adjacent pool memory in the host kernel.

## Detection

- Host bugchecks tagged to non-paged pool corruption with pool tag `mcMV`, or
  `vmswitch.sys` in the faulting stack, correlated to a guest's network activity.
- Enabling host kernel pool integrity checks (Special Pool / Driver Verifier with
  pool tracking on `vmswitch.sys`) surfaces the overflow at the moment of the
  out-of-bounds write rather than later.
- Anomalous repeated `OID_802_3_MULTICAST_LIST` updates with non-6-aligned
  lengths from a single guest.

## Mitigation

- Run a current Hyper-V servicing baseline; the multicast-OID length handling was
  corrected in early Windows Server 2016 builds. Keep hosts patched.
- Treat guest-originated RNDIS OID data as untrusted length-bearing input to the
  host kernel; on multi-tenant hosts isolate untrusted tenants.

## References

- [Hyper-V — 'vmswitch.sys' VmsMpCommonPvtHandleMulticastOids Guest to Host Kernel-Pool Overflow — Exploit-DB 39713](https://www.exploit-db.com/exploits/39713)
- [Critical 9.9 Vulnerability in Hyper-V Allowed Attackers to Exploit Azure — Akamai (vmswitch OID handling background)](https://www.akamai.com/blog/security/critical-vulnerability-in-hyper-v-allowed-attackers-to-exploit-azure)
