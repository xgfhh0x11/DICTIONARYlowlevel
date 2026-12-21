# VMware ESXi arbitrary kernel write sandbox escape (CVE-2025-22225)

> An attacker who already controls the VMX process can trigger an arbitrary VMkernel write, escaping the VMX sandbox into the hypervisor kernel.

## Mechanism

!!! note "Bug class: arbitrary kernel write / write-what-where escaping a sandbox (CWE-787 + CWE-123)"
    ESXi confines each VM's device emulation to a per-VM **VMX** user-space process, which
    is itself sandboxed away from the **VMkernel**. The VMX talks to the kernel through a
    constrained interface; the kernel is supposed to validate every address and length the
    VMX supplies so that VMX-side compromise cannot become kernel-side compromise.

    CVE-2025-22225 breaks that validation: a request originating in a compromised VMX leads
    the kernel to perform a write to an **attacker-influenced address**, i.e. a
    **write-what-where** primitive in VMkernel context. The boundary crossed is
    **VMX sandbox -> VMkernel (hypervisor)**. The violated invariant is **"the kernel must
    independently bound-check every pointer/length received across the sandbox boundary;
    it may never trust VMX-supplied addressing."**

    !!! warning "This is the second link of a chain, not the entry point"
        The precondition is *already* holding privileges within the VMX process. In the
        wild this was paired with a guest-to-VMX memory-corruption bug (e.g. an HGFS/host
        interface issue) so that a guest first compromises VMX and then uses CVE-2025-22225
        to reach the kernel. Treat it as the escape stage of a multi-bug exploit.

## Walkthrough

??? example "High-level conceptual reproduction (from VMSA-2025-0004 / NVD)"
    Conceptual, chain-level view only:

    1. **Stage 1 — own the VMX.** Use a separate guest-to-host bug to gain code execution
       or arbitrary R/W *inside* the per-VM VMX process. (Out of scope here; this is the
       documented precondition "privileges within the VMX process".)
    2. **Reach the kernel interface.** From VMX, issue the request that crosses into the
       VMkernel carrying an attacker-chosen target address/length.
    3. **Arbitrary kernel write.** The missing/insufficient bound check lets the kernel
       write attacker-controlled data to an attacker-chosen kernel location — a
       write-what-where primitive.
    4. **Sandbox escape.** Convert the kernel write into control of VMkernel (e.g. patch a
       function pointer or privilege/credential structure), completing the escape out of
       the VMX sandbox to full host compromise.

    !!! warning "Catalogue altitude"
        Specific offsets, the exact kernel interface/opcode, and the conversion-to-RIP
        gadget chain are intentionally omitted. The takeaway is the **primitive class**
        (kernel write-what-where reached from VMX) and where validation belongs.

## Detection

- **VMX crashes / core dumps:** Failed escape attempts often destabilize the VMX first —
  watch `vmware.log` for VMX panics and `vmx-zdump.*` core dumps on a given VM.
- **VMkernel anomalies:** `vmkernel.log` PSODs (purple screen) or kernel faults correlated
  with a single VM's activity suggest an attempted/partial kernel write. A VMkernel crash
  triggered from guest-driven activity is high-signal.
- **`hostd.log` / `vpxa.log`:** Unexpected world (process) terminations and restarts tied
  to one VM, especially alongside VMX core dumps.
- **Integrity baselines:** Use ESXi **Secure Boot** + **execInstalledOnly** and host
  attestation; unexpected execution or modified VMkernel state after a VMX crash burst is
  worth triage. Treat repeated VMX-then-VMkernel fault sequences as an escape attempt, not
  routine instability.

## Mitigation

!!! note "Patch"
    Apply fixes per **VMSA-2025-0004**. Per NVD, fixed builds include
    **ESXi70U3s-24585291** (7.0), **ESXi80U3d-24585383** and **ESXi80U2d-24585300** (8.0),
    plus the corresponding VMware Cloud Foundation / Telco Cloud Platform updates. This CVE
    is reported **exploited in the wild** and is in CISA's KEV catalog — patch on priority.

- **Defense in depth before patching:** Reduce the guest-to-VMX surface (remove unneeded
  emulated devices; disable host-guest file sharing / HGFS where unused) to break the
  chain's first stage.
- **Hardening:** Enable Secure Boot, `execInstalledOnly`, and TPM-based host attestation;
  enforce lockdown mode and least-privilege management access.
- **Segment management:** Isolate the ESXi management network and monitor for the
  VM-correlated VMX/VMkernel crash patterns above.

## References

- [NVD: CVE-2025-22225](https://nvd.nist.gov/vuln/detail/CVE-2025-22225)
- [VMware Security Advisory VMSA-2025-0004 (Broadcom)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/25390)
- [CWE-123: Write-what-where Condition](https://cwe.mitre.org/data/definitions/123.html)
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
