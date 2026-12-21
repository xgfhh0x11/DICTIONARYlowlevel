# Hyper-V vmswitch RNDIS OID arbitrary host read (Azure region takedown)
> A guest-supplied RNDIS OID request reaches an unvalidated pointer dereference in vmswitch.sys, letting a VM read/crash host kernel memory — a CVSS 9.9 guest-to-host bug (CVE-2021-28476) that could take down a whole Azure region.

## Mechanism

!!! note
    `vmswitch.sys` is the Hyper-V virtual-switch driver running in the **host
    kernel**. Guest synthetic NICs talk to it over VMBus using **RNDIS**, the
    Remote NDIS protocol, including **OID** (Object Identifier) requests that
    configure/query the adapter. Some OIDs legitimately reference hardware-level
    constructs (offloading, IPsec, SR-IOV) and therefore carry pointers/handles
    that are meaningful to the *host's* NDIS stack.

    CVE-2021-28476 is in the handler tied to `OID_SWITCH_NIC_REQUEST`
    (`VmsIfrInfoParams_OID_SWITCH_NIC_REQUEST`). Two flaws combine:

    1. **Trust/design flaw** — the host accepts `OID_SWITCH_NIC_REQUEST` messages
       *from a guest*, even though a guest VM should never originate them.
    2. **Missing validation** — the handler dereferences a pointer carried in the
       request without validating it. The public PoC shows the crash at
       `mov ecx, dword ptr [r10+20h]` with `r10` holding an attacker value such as
       `deadbeefbaadc0de`.

    Because the guest controls that pointer and the host dereferences it as a
    **host virtual address**, the guest gains an arbitrary read primitive (and a
    crash/DoS) directly in host kernel context — crossing the VM isolation
    boundary from a single tenant into the shared host. On Azure, where many
    tenants share Hyper-V hosts, this meant one VM could read host memory or
    crash hosts at scale — "take down whole regions of the cloud." Microsoft
    rated it **CVSS 9.9** and patched it in May 2021.

!!! warning
    The bug shipped in builds from around August 2019 and was in production for
    well over a year before the May 2021 fix. The primitive is arbitrary read /
    DoS; turning it into full RCE requires additional work, but DoS of co-tenant
    hosts is immediate.

## Walkthrough

It was found by Ophir Harpaz (Guardicore) and Peleg Hadar (SafeBreach) using
**hAFL1**, a hypervisor-aware adaptation of coverage-guided fuzzing. The crash
is reachable from a Linux guest with modified Hyper-V drivers.

??? example "Conceptual trigger path (from the public PoC write-up)"
    ```text
    Guest (modified netvsc): cause an OID_SWITCH_NIC_REQUEST to be emitted, e.g.
      ifconfig eth0 hw ether 00:11:22:33:44:55     # hits netvsc_set_mac_addr

    Host vmswitch.sys dispatch (illustrative):
      RndisDevHostHandleSetMessage
        -> VmsIfrInfoParamsNdisOidRequestBuffer
           -> VmsIfrInfoParams_OID_SWITCH_NIC_REQUEST   <-- vulnerable

    Crash site (windbg, from PoC):
      vmswitch!VmsIfrInfoParams_OID_SWITCH_NIC_REQUEST:
        mov  ecx, dword ptr [r10+20h]   ; r10 = deadbeefbaadc0de (guest-controlled)
      => MEMORY_MANAGEMENT / arbitrary read of host VA
    ```

Expected effect on a vulnerable host: a guest-controlled value is dereferenced
as a host kernel pointer, producing a host-kernel read or bugcheck (host DoS).

## Detection

- Host bugchecks originating in `vmswitch.sys` correlated to a specific guest's
  network activity; collect and triage host kernel crash dumps referencing the
  OID-request dispatch path.
- Anomalous RNDIS traffic: a guest emitting `OID_SWITCH_NIC_REQUEST` (which guests
  should not originate) is itself a strong indicator.
- Repeated host network-stack instability isolated to one tenant on a shared host.

## Mitigation

- Apply the **May 2021** Microsoft security update for **CVE-2021-28476**; the fix
  adds validation so guest-originated/invalid OID requests are rejected before the
  pointer is dereferenced. Affected products span Windows 7/8.1/10 and Windows
  Server 2008–2019 editions with Hyper-V.
- Keep Hyper-V hosts on a patched servicing baseline; on multi-tenant hosts treat
  guest network drivers as untrusted input to the host kernel.

## References

- [Critical 9.9 Vulnerability in Hyper-V Allowed Attackers to Exploit Azure — Akamai (Guardicore)](https://www.akamai.com/blog/security/critical-vulnerability-in-hyper-v-allowed-attackers-to-exploit-azure)
- [hAFL1 — Our Journey of Fuzzing Hyper-V and Discovering a Critical 0-Day — Akamai](https://www.akamai.com/blog/security/discovering-a-critical-0-day)
- [0vercl0k/CVE-2021-28476 — PoC and crash analysis (GitHub)](https://github.com/0vercl0k/CVE-2021-28476/blob/main/README.md)
