# PixieFail: Destination Options infinite loop (CVE-2023-45232)

> Quarkslab's denial-of-service in TianoCore EDK II's IPv6 stack (CVE-2023-45232): parsing an unknown option in an IPv6 Destination Options extension header whose `Length` field is 0 leaves the parse offset unchanged, trapping the firmware in an infinite loop during PXE boot.

## Mechanism

!!! note
    UEFI firmware doing **PXE/HTTP network boot** runs TianoCore EDK II's IPv6
    stack (`NetworkPkg/Ip6Dxe`). The trust boundary that breaks is
    **network-to-firmware**: the firmware parses IPv6 packets — including
    extension headers — from whatever sends them on the link, before the OS is
    in control.

    IPv6 **Destination Options** (and Hop-by-Hop Options) headers carry a
    TLV-encoded list of options: each option is `[Type][Length][Value]`. A parser
    walks the list by repeatedly advancing its offset by `2 + Length`. The
    invariant that keeps the loop terminating is that **every step advances the
    offset by at least one byte**. For unknown option types the action is decided
    by the high bits of `Type`, but the offset must still advance past the
    option.

    The bug: when EDK II encounters an **unknown option type**, it does **not
    check that `Length` is non-zero** before advancing. With `Length == 0`, the
    advance is `2 + 0`... but for the unknown-option handling path the offset is
    not moved past the option, so the parser re-reads the same option forever —
    an **infinite loop** (CWE-835) that prevents the system from completing boot.
    The affected logic is in `Ip6IsOptionValid` in
    `NetworkPkg/Ip6Dxe/Ip6Option.c`.

## Walkthrough

Conceptual reproduction from the public Quarkslab advisory and Tianocore fix;
this is a DoS, not code execution.

**Reaching the parser.** A PXE/HTTP-booting target receiving IPv6 traffic parses
extension headers in `Ip6Dxe`. The attacker (adjacent network) sends an IPv6
packet containing a **Destination Options** header with a crafted unknown
option.

**The non-advancing step.** The option-walk consults `Ip6IsOptionValid`; for an
unknown type with `Length == 0`, the offset fails to move:

??? example "Conceptual shape of the missing non-zero-length guard"
    ```c
    /* Destination/Hop-by-Hop option: [Type][Length][Value...] */
    while (offset < header_len) {
        type = opts[offset];
        len  = opts[offset + 1];

        if (!Ip6IsOptionValid(type, len)) {
            /* unknown type handling: MISSING check that 'len' advances offset */
            /* with len == 0, offset is not pushed past the option -> spin */
            continue;                 /* re-reads the same option forever */
        }
        offset += 2 + len;            /* normal advance */
    }
    ```
    Because the unknown-option path does not enforce a minimum advance, a single
    zero-length unknown option hangs the boot.

**Effect.** Denial of service: the machine cannot finish network boot
(CWE-835, CVSS 7.5, attack vector Network).

!!! warning
    Requires the target to be performing IPv6 network boot and an attacker able
    to inject IPv6 packets on the path/segment. The fix is public and patched.

## Detection

- Boot hangs during IPv6 PXE/HTTP boot; firmware watchdog timeouts.
- Network monitoring for IPv6 Destination/Hop-by-Hop Options headers containing
  unknown options with zero length on the PXE segment.

## Mitigation

- Apply the Tianocore EDK II fix (GHSA-hc6x-cw6p-gj7h / bugzilla 4518) and the
  vendor firmware update enforcing forward progress on unknown options.
- Disable network boot or restrict it to trusted, segmented, authenticated
  networks.

## References

- [PixieFail: Nine vulnerabilities in Tianocore's EDK II IPv6 network stack — Quarkslab](https://blog.quarkslab.com/pixiefail-nine-vulnerabilities-in-tianocores-edk-ii-ipv6-network-stack.html)
- [Tianocore EDK2 advisory GHSA-hc6x-cw6p-gj7h (NetworkPkg IP stack)](https://github.com/tianocore/edk2/security/advisories/GHSA-hc6x-cw6p-gj7h)
- [VU#132380 — Vulnerabilities in EDK2 NetworkPkg IP stack implementation (CERT/CC)](https://kb.cert.org/vuls/id/132380)
