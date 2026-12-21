# Kernel pool overflow from restrictive chunk size (CVE-2021-31969)

> Conceptual catalogue of CVE-2021-31969, a `cldflt.sys` paged-pool overflow driven by an integer underflow, and the "restrictive chunk size" grooming used to escape a small, isolated allocation.

## Mechanism

!!! note "Root cause"
    `cldflt.sys` (the Windows Cloud Files Mini Filter) processes reparse-point /
    placeholder data in `HsmpRpiDecompressBuffer`. An attacker-controlled length
    is taken from reparse data, `+8` is added and used to size a small kernel
    allocation, but later `-12` is subtracted before passing the value to
    `RtlDecompressBuffer`. With length 0 the subtraction **underflows** to
    `0xFFFFFFF4`; marking the LZNT1 header "uncompressed" makes the decompress
    behave like a `memcpy`, yielding a controlled paged-pool overflow.

The "restrictive chunk size" problem is that the overflow starts from a fixed
small (0x20-byte) allocation that the LFH would normally isolate — so the bug
needs grooming to reach a useful neighbour.

## Walkthrough

High-level (ZDI "Underflowing in the Clouds", STAR Labs):

1. **Trigger the underflow** via crafted reparse-point compression data.
2. **Escape isolation.** Spray both LFH buckets and Variable-Size (VS)
   subsegments (using objects such as `_WNF_STATE_DATA`, `_TOKEN`, termination
   ports) so differently-typed subsegments become contiguous (see
   `kernel-low-fragmentation-heap-exploitation`).
3. **Cross the boundary** into a more powerful neighbour: corrupt a WNF
   state-data size field for a relative R/W primitive, pivot to an adjacent
   `_TOKEN`, manipulate it (via `NtSetInformationToken`) into arbitrary R/W.
4. **Escalate.** Locate the SYSTEM `EPROCESS` and steal its token.

## Detection

- Non-admin processes manipulating cloud placeholder files / reparse points with
  malformed compression headers.
- Bugchecks naming `cldflt.sys`; pool-corruption bugchecks (0x19, 0xC2)
  correlated with a low-priv process.
- Bursts of WNF state / token / object creation immediately before a cldflt
  crash; a non-system process suddenly running as SYSTEM.
- Special Pool / Driver Verifier on `cldflt.sys` surfaces the overflow.

## Mitigation

- Microsoft's fix (Patch Tuesday, June 8, 2021) requires the retrieved length be
  ≥ 4, eliminating the underflow. Apply June 2021+ cumulative updates.
- Segment LFH/VS pool hardening reduces cross-type adjacency; disable the Cloud
  Files feature where unused.
- CVSS 3.1 7.8 (High).

## References

- [CVE-2021-31969: Underflowing in the Clouds (Zero Day Initiative)](https://www.thezdi.com/blog/2021/7/19/cve-2021-31969-underflowing-in-the-clouds)
- [Exploitation of a kernel pool overflow from a restrictive chunk size — CVE-2021-31969 (STAR Labs)](https://starlabs.sg/blog/2023/11-exploitation-of-a-kernel-pool-overflow-from-a-restrictive-chunk-size-cve-2021-31969/)
