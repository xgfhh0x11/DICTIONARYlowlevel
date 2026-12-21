# VirtualBox Core RDP guest-to-host escape (CVE-2023-22018)

> A network-reachable memory-corruption flaw in VirtualBox's VRDP (Remote Desktop) USB-request handling, leading to remote code execution in the VRDP service context.

## Mechanism

!!! note "Bug class / invariant"
    VirtualBox's optional **VRDP** (VirtualBox Remote Desktop Protocol) service exposes a VM's
    console over RDP, including USB device redirection. The invariant is that **data arriving over
    the network RDP channel is untrusted and must be validated** before it drives buffer
    operations.

    CVE-2023-22018 is a **memory-corruption** flaw from missing validation of attacker-supplied
    data in **USB request message** processing over VRDP. Because the input arrives over the
    network and is insufficiently checked, a crafted USB request corrupts service memory.

The conceptual root cause is the same emulator/parser trust gap, but the attack surface is the
*network-facing* RDP service rather than the guest: the impact is RCE in the VRDP/VMM context.

## Walkthrough

!!! warning "Conceptual only"
    High-level model from NVD and the ZDI advisory (ZDI-23-982). No exploit, offsets, or gadgets
    are provided.

1. **Reach the VRDP service** over the network (no authentication required per NVD; "difficult to
   exploit").
2. **Send a crafted USB request message** whose fields are not properly validated by the service.
3. **Corrupt service memory** via the missing-validation path.
4. **Achieve RCE** in the VRDP/VMM service context (CVSS C:H/I:H/A:H).

## Detection

!!! note "Host / telemetry signals"
    - **VRDP service crashes/restarts** correlated with inbound RDP USB traffic; collect dumps.
    - **Network exposure:** unexpected inbound connections to the VRDP listener.
    - **EDR:** anomalous behavior or child-process creation by the VirtualBox VRDP service.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the Oracle patch.** Fixed in VirtualBox **6.1.46** and **7.0.10** (Oracle CPU,
      October 2023).
    - **Disable VRDP** if not needed; do not expose the VRDP listener to untrusted networks.
    - **Network-segment / firewall** the RDP port; require VPN/management-network access.
    - **Keep VirtualBox current** via Oracle Critical Patch Updates.

## References

- [NVD — CVE-2023-22018](https://nvd.nist.gov/vuln/detail/CVE-2023-22018)
- [Zero Day Initiative — ZDI-23-982: VirtualBox VRDP Memory Corruption RCE](https://www.zerodayinitiative.com/advisories/ZDI-23-982/)
