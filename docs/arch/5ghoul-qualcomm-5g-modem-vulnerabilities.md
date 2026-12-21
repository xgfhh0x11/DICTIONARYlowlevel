# 5Ghoul: Qualcomm 5G modem vulnerabilities (CVE-2023-33042 / 33043 / 33044)

> A rogue gNB injects malformed RRC, MAC/RLC, or NAS-carrying downlink frames pre-authentication to crash, deny service, or downgrade Qualcomm X55/X60 5G modems off 5G to 4G.

## Mechanism

!!! note
    The Qualcomm members of the 5Ghoul family (disclosed by the ASSET Research
    Group, NUS) exploit the same invariant violation as their MediaTek
    siblings: the 5G modem **acts on control-plane messages received over the
    air before NAS-layer authentication has proven the network's identity**.

    During RRC connection setup the Qualcomm Snapdragon X55/X60 modem firmware
    parses ASN.1 RRC structures (`pdcch-Config`), reassembles MAC/RLC PDUs, and
    relays NAS PDUs delivered inside `dlInformationTransfer`. Each of these
    parsing/dispatch paths makes assumptions about field values, header types,
    and message identifiers that a conformant network would always satisfy. A
    rogue gNB on the cell the victim camps on can violate those assumptions.

    Two distinct outcomes arise. Most CVEs hit a **reachable assert** that
    aborts the modem, producing a crash/reboot and temporary denial of service.
    CVE-2023-33042 is different and arguably more dangerous: a malformed
    `pdcch-Config` does not crash the modem but leaves it **unable to complete
    any 5G connection**, forcing the device to fall back to 4G/LTE — a
    **downgrade attack** that exposes the victim to the larger, older attack
    surface of the 4G stack. The trust boundary crossed is the implicit
    assumption that pre-auth downlink signaling originates from a benign cell.

## Walkthrough

The ASSET team discovered these via over-the-air fuzzing: a rogue gNB and 5G
core (OpenAirInterface + Open5GS) feed mutated downlink frames to a live
target handset while monitoring for modem crash, DoS, or downgrade.

Qualcomm-side CVEs and triggers from the disclosure:

| CVE | Short name | Bug class | Trigger (layer) |
|-----|-----------|-----------|-----------------|
| CVE-2023-33042 | Disabling 5G / downgrade via invalid RRC pdcch-Config | Hang / state corruption | RRC Setup with invalid optional bits in `pdcch-Config` (`tpc-PUCCH`) |
| CVE-2023-33043 | Invalid MAC/RLC PDU | Reachable assert | Malformed RLC Status PDU; MAC header changed (e.g. `0x41` DL-SCH -> `0xB5`) |
| CVE-2023-33044 | NAS unknown PDU | Reachable assert | Invalid NAS PDU in `dlInformationTransfer` (e.g. third byte changed from `0xC0`, NAS Authentication Request) |

The downgrade path (CVE-2023-33042) conceptually looks like:

```
[rogue gNB] -- RRC Connection Setup (pdcch-Config tpc-PUCCH mutated) --> [victim UE]
[X55/X60 modem] -- enters bad state --> all 5G connection attempts fail
[victim] -- falls back --> 4G/LTE   (attacker now targets the LTE surface)
```

??? example "Observed effects"
    - CVE-2023-33042: the device can no longer attach to any 5G network until
      the modem state is reset; in practice the user is pushed onto 4G.
    - CVE-2023-33043 / 33044: the modem crashes and auto-recovers; sustained
      DoS requires the attacker to keep re-injecting the malformed frame on
      each re-attach while the rogue cell stays active.

!!! warning
    Transmitting these frames requires an active rogue gNB on 5G spectrum.
    Doing so outside a shielded lab is illegal and interferes with legitimate
    users. Only reproduce under authorization in a Faraday/test environment.

## Detection

Watch for modems that suddenly refuse 5G and persistently camp on 4G, repeated
baseband resets, or RRC re-attach storms — especially when an unrecognized gNB
advertising a known PLMN is observed. Rogue-base-station detection tooling can
flag the unauthorized cell.

## Mitigation

Qualcomm published patches across the affected chipset models (Qualcomm noted
70+ chipsets affected); fixes reach users through OEM security updates. Defense
in depth: harden pre-auth RRC/MAC/RLC/NAS parsers against malformed encodings,
convert aborting asserts into recoverable error handling, and keep handset
security patch level current. Where feasible, monitoring for and resisting
unexpected 5G->4G downgrades reduces exposure to CVE-2023-33042.

## References

- [5Ghoul disclosure (ASSET Research Group, NUS)](https://asset-group.github.io/disclosures/5ghoul/disclosure.html)
- [5Ghoul project page](https://asset-group.github.io/disclosures/5ghoul/)
- [5ghoul-5g-nr-attacks (source / PoC)](https://github.com/asset-group/5ghoul-5g-nr-attacks)
