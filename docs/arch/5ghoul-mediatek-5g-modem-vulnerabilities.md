# 5Ghoul: MediaTek 5G modem vulnerabilities (CVE-2023-32842/32844/20702/32846/32841/32843/32845)

> A rogue 5G base station sends malformed downlink RRC/RLC frames before NAS security is established, crashing or rebooting MediaTek Dimensity 5G modem firmware over the air.

## Mechanism

!!! note
    5Ghoul is a family of implementation flaws in commercial 5G NR (New Radio)
    modem firmware, disclosed by the ASSET Research Group (NUS). The core
    invariant being violated is the **trust the modem extends to downlink
    control-plane messages before mutual authentication completes**.

    During the 5G attach procedure the device (UE) and network exchange
    Radio Resource Control (RRC) and lower-layer (MAC/RLC) messages *before*
    NAS-layer security and authentication are negotiated. A device cannot yet
    distinguish a legitimate gNB from a rogue one, so it must parse and act on
    these frames blindly. The MediaTek modem firmware (Dimensity 900/1200 in
    the disclosure) contains parsers for ASN.1-encoded RRC structures
    (`spCellConfig`, `pucch`/`CSIReportConfig`, `searchSpacesToAddModList`,
    `physicalCellGroupConfig`, uplink config elements) and for RLC PDUs that
    were not hardened against out-of-spec or truncated encodings.

    When an attacker who controls the radio link (a rogue gNB built from an
    SDR + open-source 5G stack) hands the UE a malformed frame, the parser
    either hits a **reachable assert** (an internal sanity check that aborts
    the firmware) or **dereferences a null/invalid pointer**, faulting the
    modem. Because this happens *pre-authentication*, the attacker needs no
    SIM secrets and no prior pairing — the trust boundary crossed is "anything
    transmitted on the cell I am camping on must be a benign network."

## Walkthrough

The ASSET group found these bugs with an **over-the-air fuzzing framework**:
a rogue gNB and 5G core (built on OpenAirInterface and Open5GS) mutate the
downlink frames sent to a real target handset, then watch for modem crashes,
reboots, or connectivity loss.

Per the disclosure, the MediaTek-side CVEs and their triggers:

| CVE | Short name | Bug class | Trigger (layer) |
|-----|-----------|-----------|-----------------|
| CVE-2023-32842 | Invalid RRC Setup spCellConfig | Reachable assert | Malformed RRC Setup `spCellConfigDedicated` |
| CVE-2023-32844 | Invalid RRC pucch CSIReportConfig | Reachable assert | RRC Setup with bad `searchSpacesToAddModList` element |
| CVE-2023-20702 | Invalid RLC Data Sequence | Null pointer deref | Malformed RLC Status PDU / RLC header fields |
| CVE-2023-32846 | Truncated RRC physicalCellGroupConfig | Null deref / mem access | Truncated RRC Setup `physicalCellGroupConfig` |
| CVE-2023-32841 | Invalid RRC searchSpacesToAddModList | Reachable assert | Bad `monitoringSymbolsWithinSlots` field |
| CVE-2023-32843 | Invalid RRC Uplink Config Element | Reachable assert | Bad `qcl-Type` / `resourceAllocation` values |
| CVE-2023-32845 | Null RRC Uplink Config Element | Reachable assert | `pdsch-Config` set to `release` leaving uplink element null |

Conceptually the attacker stands up the rogue cell, lets the victim camp and
begin RRC setup, then injects a mutated downlink frame:

```
[rogue gNB]  -- RRC Connection Setup (spCellConfigDedicated mutated) -->  [victim UE]
[victim modem firmware]  -- parse ASN.1 --> reachable assert / NULL deref --> CRASH
```

??? example "Observed effect"
    The disclosure reports the modem crashing and rebooting (on the order of
    seconds) per injected frame. Sustained denial of service is achieved by an
    attacker who keeps the rogue cell active and re-injects the malformed frame
    on each re-attach, producing a continuous reboot loop and loss of 5G
    connectivity for the victim.

!!! warning
    These are real radio-layer attacks against production handsets. Reproducing
    them requires transmitting on licensed 5G spectrum from an SDR, which is
    illegal without authorization and can disrupt nearby legitimate devices.
    Only perform such work inside a shielded/Faraday test environment under
    proper authorization.

## Detection

Symptom-level detection: unexplained baseband/modem crashes and reboots,
repeated RRC re-attaches, or unexpected loss of 5G service when a rogue cell
is present. Network-side, the presence of an unauthorized gNB broadcasting a
recognized PLMN can be detected with rogue-base-station monitoring.

## Mitigation

MediaTek issued firmware patches for the affected Dimensity modems (delivered
to device vendors and pushed via OEM security updates). The general defensive
principle is to harden pre-authentication RRC/RLC/MAC parsers against
out-of-spec encodings and to replace reachable asserts with graceful error
handling rather than firmware abort. Keep handset firmware/security patch
level current.

## References

- [5Ghoul disclosure (ASSET Research Group, NUS)](https://asset-group.github.io/disclosures/5ghoul/disclosure.html)
- [5Ghoul project page](https://asset-group.github.io/disclosures/5ghoul/)
- [5ghoul-5g-nr-attacks (source / PoC)](https://github.com/asset-group/5ghoul-5g-nr-attacks)
