# PixieFail: ND Redirect out-of-bounds read (CVE-2023-45231)

> A truncated option inside an IPv6 Neighbor Discovery *Redirect* message slips
> past EDK II's option validator, which then reads the missing length byte past
> the end of the packet — an out-of-bounds read / information disclosure.

## Mechanism

!!! note "A 1-byte option that the validator never inspects"
    ICMPv6 options are TLV-style: byte 0 is the type, byte 1 is the length.
    `Ip6IsNDOptionValid()` walks options with a loop guarded by:

    ```c
    while (Offset + sizeof(IP6_OPTION_HEADER) - 1 < OptionLen) { ... }
    return TRUE;
    ```

    If the Redirect carries a *single truncated option* consisting of only the
    type byte (the length byte is missing/off the end), the loop condition is
    false on entry, the loop body never runs, and the function **returns `TRUE`
    (valid)** anyway. Later processing in `Ip6ProcessRedirect()` then dereferences
    the option's length field — which lies past the received buffer — performing
    an out-of-bounds read. The broken invariant: *"a validated option has all of
    its header bytes present."*

Vulnerable code lives in `NetworkPkg/Ip6Dxe/Ip6Nd.c` and `Ip6Option.c`. Impact:
information disclosure / out-of-bounds read.

## Walkthrough

Conceptual reproduction (link-local IPv6, OVMF/QEMU target on the boot link):

```text
1. Target's IPv6 stack is active during network boot.
2. Send a crafted ICMPv6 Neighbor Discovery Redirect whose options section
   ends with a single byte (option type only, length byte truncated away).
3. Ip6IsNDOptionValid() returns TRUE; Ip6ProcessRedirect() reads the absent
   length byte -> OOB read of adjacent memory.
```

Quarkslab ships `pixiefail-CVE-2023-45231.py`. Expected result: OOB read; the
disclosed bytes can be reflected/observed depending on layout, or cause a fault.

## Detection

- Monitor for ICMPv6 Redirect frames on the PXE link with malformed/truncated
  option trailers.
- Only routers should emit ND Redirects; host-sourced Redirects are suspicious.

## Mitigation

- Apply the EDK II `NetworkPkg` fix that rejects options whose header is not
  fully present before validating/parsing them.
- Filter ICMPv6 Redirects on access ports (RA Guard / ND inspection).

## References

- [PixieFail: Nine vulnerabilities in Tianocore's EDK II IPv6 network stack — Quarkslab](https://blog.quarkslab.com/pixiefail-nine-vulnerabilities-in-tianocores-edk-ii-ipv6-network-stack.html)
- [quarkslab/pixiefail PoC repository](https://github.com/quarkslab/pixiefail)
