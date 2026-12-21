# PixieFail: weak PRNG (CVE-2023-45237)

> EDK II's network stack uses a trivial linear-congruential generator for
> security-sensitive identifiers (DNS query IDs, IP IDs, transaction IDs, source
> ports, fragment IDs), letting an attacker recover its state and forge
> matching responses.

## Mechanism

!!! note "A textbook LCG used for unpredictable IDs"
    Several network values must be unpredictable to resist off-path spoofing:
    DNS query IDs, IPv4 IP IDs, DHCP transaction IDs, UDP/TCP source ports, and
    IPv6 fragment IDs. EDK II generates them with `NET_RANDOM()`:

    ```c
    #define NET_RANDOM(Seed) \
      ((UINT32)((UINT32)(Seed) * 1103515245UL + 12345) % 4294967295UL)
    ```

    This is a single-step linear-congruential generator, seeded by
    `NetRandomInitSeed()` from system time and a monotonic counter. It does not
    produce a uniform distribution and, critically, **an external observer can
    recover the internal state** from a few outputs and then predict all future
    values. The broken invariant: *"these IDs are drawn from a CSPRNG."*

Vulnerable code: `NET_RANDOM()` in `NetworkPkg/Include/Library/NetLib.h` and
`NetRandomInitSeed()` in `NetworkPkg/Library/DxeNetLib/DxeNetLib.c`. Impact:
DNS cache poisoning, DHCP spoofing, session hijacking, info leakage.

## Walkthrough

Conceptual reproduction (off-path attacker on the boot network):

```text
1. Observe a few NET_RANDOM-derived values (e.g. successive DNS query IDs or
   ephemeral source ports during boot name resolution).
2. Solve for the LCG state (multiplier 1103515245, increment 12345 are known).
3. Predict the next DNS query ID + source port and race a forged DNS response
   that matches -> DNS cache poisoning of the boot resolver.
```

Expected result on an unpatched build: forged responses are accepted because
the predicted transaction ID / port match, enabling redirection of name
resolution during boot.

## Detection

- Protocol-level weakness; observe for duplicate/forged DNS responses winning
  races, or boot name resolution pointing at unexpected hosts.

## Mitigation

- Apply the EDK II fix replacing `NET_RANDOM` seeding/output with
  EFI_RNG_PROTOCOL-backed randomness.
- Prefer authenticated boot transports and validate downloaded image
  signatures so a poisoned lookup cannot yield a trusted image.

## References

- [PixieFail: Nine vulnerabilities in Tianocore's EDK II IPv6 network stack — Quarkslab](https://blog.quarkslab.com/pixiefail-nine-vulnerabilities-in-tianocores-edk-ii-ipv6-network-stack.html)
- [quarkslab/pixiefail PoC repository](https://github.com/quarkslab/pixiefail)
