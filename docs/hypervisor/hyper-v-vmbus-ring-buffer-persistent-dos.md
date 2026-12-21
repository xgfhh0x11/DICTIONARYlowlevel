# Hyper-V VMBus ring-buffer persistent DoS
> An authenticated guest sends malformed VMBus packets that the host fails to validate, driving the Hyper-V host into resource exhaustion that hangs every VM until the host is restarted (CVE-2011-1872, MS11-047).

## Mechanism

!!! note
    VMBus is the high-speed channel between Hyper-V guests and the host. Each
    device channel uses a pair of shared-memory **ring buffers** (one inbound,
    one outbound); the guest's synthetic drivers (e.g. `netvsc`) enqueue packets
    and signal the host, whose virtualization stack (`vmswitch.sys` and the
    Virtual Infrastructure Driver `vid.sys`) dequeues and processes them.

    CVE-2011-1872 arises because the host **insufficiently validates specific
    sequences of guest-supplied VMBus packets**. A crafted packet (the public
    Core Security PoC manipulated a length field at packet offset `0x20`, e.g.
    a QWORD larger than `0xffeff`, and converted ordinary "Simple" packets into
    `GpaDirect` packets) drives the host packet-processing path into excessive
    resource consumption — effectively an unbounded/looping processing state in
    the Hyper-V server.

    It crosses the isolation boundary because, although the attacker only has
    administrator rights *inside one guest*, the malformed packet consumes the
    **shared host** processing resources. Once the host stops servicing VMBus
    requests, **all** co-located guests on that host become non-responsive — a
    single tenant denies service to every other tenant. It is "persistent"
    because the condition does not self-clear: the host must be restarted to
    recover; restarting individual guests does not help.

!!! warning
    This is a denial-of-service issue only — Microsoft notes it does not allow
    code execution or privilege elevation on the host. The impact is availability:
    one untrusted guest can take down the whole host and its neighbors.

## Walkthrough

The public PoC (Exploit-DB 17401, Core Security) injects kernel-mode code into
the guest's network stack so it can emit a malformed packet the normal driver
would never produce.

??? example "Conceptual trigger (from the public Core Security PoC)"
    ```text
    Guest side (kernel, illustrative):
      - hook memcpy inside netvsc50.sys
      - when the synthetic NIC assembles an outbound VMBus packet,
        rewrite the packet header:
          packet.type  = GpaDirect      // was "Simple"
          *(QWORD*)(packet + 0x20) = 0x3333333333333333   // oversized length

    Host side (vid.sys):
      VidLockObjectShared() validates the length field at +0x20.
      With length > 0xffeff it returns 0xC0370022 and the packet is never
      completed normally -> the host processing path fails to make progress.
    ```

Expected effect on a vulnerable host (Windows Server 2008 / 2008 R2 x64 with the
Hyper-V role): the Hyper-V server stops responding to VMBus requests; all guests
on the host hang. Recovery requires a host restart.

## Detection

- Host hang/availability monitoring: sudden loss of responsiveness across *all*
  guests on a single host (rather than one VM) is the signature of a shared-host
  DoS.
- Hyper-V/VMBus event logs and `vmms`/`vid` watchdog timeouts; correlate the
  unresponsiveness window with activity originating from one guest.
- Resource-exhaustion telemetry on the host (CPU stuck in the virtualization
  worker path, stalled VMBus channel processing).

## Mitigation

- Apply **MS11-047** (KB2525835); the update corrects how the Hyper-V server
  validates VMBus packets sent from guest to host. A host restart is required to
  complete installation. Affected: Windows Server 2008 / 2008 R2 x64 (incl.
  Server Core and standalone Hyper-V Server) with the Hyper-V role enabled.
- Microsoft identified no workarounds; patching is the remediation.
- Operationally: do not grant untrusted users administrative access inside guests
  on shared Hyper-V hosts; isolate untrusted tenants onto dedicated hosts.

## References

- [Microsoft Security Bulletin MS11-047 — Vulnerability in Hyper-V Could Allow Denial of Service (CVE-2011-1872)](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2011/ms11-047)
- [CVE-2011-1872 — CVE.org record](https://www.cve.org/CVERecord?id=CVE-2011-1872)
- [Microsoft Hyper-V Persistent Denial of Service (MS11-047) — Exploit-DB 17401](https://www.exploit-db.com/exploits/17401)
