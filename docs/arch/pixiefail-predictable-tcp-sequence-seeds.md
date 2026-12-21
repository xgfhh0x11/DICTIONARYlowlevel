# PixieFail: predictable TCP sequence seeds (CVE-2023-45236)

> EDK II's TCP stack derives Initial Sequence Numbers from a fixed base plus a
> constant increment, so an off-path attacker can predict ISNs and hijack or
> spoof TCP connections used during network boot (e.g. HTTP boot).

## Mechanism

!!! note "A counter where a CSPRNG is required"
    TCP's Initial Sequence Number (ISN) must be unpredictable to defend against
    blind connection spoofing and session injection (the classic Morris/Mitnick
    attack). EDK II's `TcpGetIss()` instead returns a global counter seeded with
    a *fixed* constant and bumped by *fixed* increments:

    ```c
    #define TCP_BASE_ISS       0x4d7e980b
    #define TCP_ISS_INCREMENT_1 2048
    #define TCP_ISS_INCREMENT_2 100
    mTcpGlobalIss += TCP_ISS_INCREMENT_1;
    ```

    No cryptographic randomness is mixed in. An attacker who observes (or simply
    knows) one ISN can compute future ISNs, satisfying the sequence-number check
    a TCP peer uses to accept segments. The broken invariant: *"the ISN is drawn
    unpredictably from a large space."* This is RFC 1948 (1996) / RFC 6528 in
    reverse.

Vulnerable function: `TcpGetIss()` in `NetworkPkg/TcpDxe/TcpMisc.c`. Impact:
TCP session hijacking and spoofing.

## Walkthrough

Conceptual reproduction (off-path attacker on the boot network):

```text
1. Target uses TCP during boot (HTTP(S) boot / image download over TCP).
2. Observe one ISN, or derive it from the known base+increment sequence.
3. Predict the next ISN and inject crafted segments (RST, data) that the EDK II
   TCP stack accepts because they fall within the expected sequence window.
```

Expected result on an unpatched build: the attacker can spoof/hijack the boot
TCP connection (e.g. redirect or tamper an HTTP-boot download) without being
on-path.

## Detection

- This is a protocol-design weakness; on-wire it looks like a normal TCP
  injection. Watch for injected RSTs / unexpected segment sources on the boot
  TCP flow and for image-download integrity failures.

## Mitigation

- Apply the EDK II fix that seeds ISN generation from a strong entropy source
  (EFI_RNG_PROTOCOL).
- Use authenticated/integrity-checked boot transports (HTTPS boot, signed
  images) so a hijacked TCP stream cannot deliver tampered content.

## References

- [PixieFail: Nine vulnerabilities in Tianocore's EDK II IPv6 network stack — Quarkslab](https://blog.quarkslab.com/pixiefail-nine-vulnerabilities-in-tianocores-edk-ii-ipv6-network-stack.html)
- [quarkslab/pixiefail PoC repository](https://github.com/quarkslab/pixiefail)
