# VirtualBox Core privilege escalation (CVE-2023-22098)

> An inverted bounds check in VirtualBox's virtio-net VLAN handling turns a guest-supplied VLAN ID into an out-of-bounds array write, enabling guest-to-host escape.

## Mechanism

!!! note "Bug class / invariant"
    VirtualBox emulates the **virtio-net** network adapter inside the host VMM. The invariant is
    that a guest-supplied VLAN ID used as an array index must be range-checked. CVE-2023-22098 is
    an **out-of-bounds write** caused by an *inverted* comparison: the validation in
    `virtioNetR3CtrlVlan()` rejects IDs that are too *small* instead of too *large*
    (`uVlanId > VIRTIONET_MAX_VLAN_ID` where it should be `<`), so an out-of-range VLAN ID passes
    and is then used to index `aVlanFilter`.

    The result is an [out-of-bounds write](../primitive/out-of-bounds-write.md) into host VMM
    memory adjacent to the VLAN filter array (the public analysis also notes compounding off-by-one
    sizing), crossing the guest→host boundary.

The conceptual root cause is a single flipped relational operator in a bounds check — a textbook
example of how one inverted comparison converts validated input into an arbitrary index.

## Walkthrough

!!! warning "Conceptual only"
    High-level model from the public Google security-research advisory (GHSA-q7p4-pxjx-6h42). No
    weaponized exploit, offsets, or gadget chain is reproduced.

1. **Drive the virtio-net control queue** from a privileged guest, issuing a
   `VIRTIONET_CTRL_VLAN` command with an out-of-range VLAN ID.
2. **Pass the inverted check.** Because the comparison is reversed, the oversized ID is accepted.
3. **Index out of bounds.** The ID is used as an index into the VLAN-filter array, writing outside
   it into adjacent host VMM memory.
4. **Shape into escape.** The OOB write is steered into host control structures to achieve
   guest-to-host code execution (CVSS C:H/I:H/A:H, scope changed) or DoS.

## Detection

!!! note "Host / telemetry signals"
    - **VMM crashes:** repeated VirtualBox process faults tied to one guest's network activity;
      collect crash dumps / VBox.log.
    - **Anomalous virtio-net control traffic:** a guest issuing malformed VLAN control commands.
    - **EDR on host:** memory-corruption or unexpected control-flow indicators in the VMM process.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the Oracle patch.** Fixed in VirtualBox **7.0.12** (Oracle Critical Patch Update,
      October 2023).
    - **Keep VirtualBox current** via Oracle Critical Patch Updates.
    - **Prefer minimal/needed network features;** only run trusted guests.
    - **Least-privilege the VMM** on the host to contain a successful escape.

## References

- [NVD — CVE-2023-22098](https://nvd.nist.gov/vuln/detail/CVE-2023-22098)
- [Google Security Research — GHSA-q7p4-pxjx-6h42 (virtio-net OOB write)](https://github.com/google/security-research/security/advisories/GHSA-q7p4-pxjx-6h42)
- [google/security-research PoC — oracle/virtualbox/cve-2023-22098](https://github.com/google/security-research/tree/master/pocs/oracle/virtualbox/cve-2023-22098)
