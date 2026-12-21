# VMware drag-and-drop out-of-bounds memory guest-to-host RCE (CVE-2016-7461)

> An out-of-bounds memory access in the VMware drag-and-drop backdoor channel lets a guest execute code in the host Workstation/Fusion process — a full VM escape demonstrated at PwnFest 2016.

## Mechanism

!!! note "Bug class: guest-controlled offset/length in a host-side backdoor RPC handler"
    VMware Workstation and Fusion expose host integration features — drag-and-drop
    (DnD), copy-and-paste (C&P), shared folders — to the guest over a
    **backdoor channel** (the VMware "RPCI" / guest-RPC mechanism reached through
    the magic I/O port `0x5658`/`VMWARE_MAGIC`). The guest sends structured DnD
    protocol messages that the host VMX process parses and acts on.

    The security invariant is that the **host** must treat every field in those
    messages as untrusted: lengths, offsets, and counts coming from the guest
    must be validated before they are used to index or copy host memory. In
    CVE-2016-7461 the DnD message handling trusts a guest-supplied size/offset and
    performs an out-of-bounds memory access (read and/or write) on a host-side
    buffer. Because the parsing runs inside the privileged `vmware-vmx` process on
    the host, a controlled out-of-bounds *write* corrupts host memory the guest
    should never reach, turning a guest message into host code execution.

    The boundary crossed is guest->host: the backdoor RPC is the *intended*
    communication path, but the missing validation makes it an unintended memory
    corruption primitive. This is the classic "trust the host integration RPC"
    failure that recurs across DnD/C&P/shared-folder code.

## Walkthrough

This was reported by Qinghao Tang, Xinlei Ying (360 Marvel Team) and lokihardt
at **PwnFest 2016** as a working guest-to-host escape. At a conceptual level:

1. The guest opens the backdoor/RPCI channel and negotiates the DnD protocol
   version.
2. The guest sends a crafted sequence of DnD messages whose embedded
   size/offset field is inconsistent with the data actually supplied.
3. The host DnD handler uses that field without proper bounds checking, reading
   or writing outside the intended buffer in the VMX address space.
4. By shaping the surrounding host heap and choosing the out-of-bounds target,
   the attacker steers the corruption into a control-flow takeover of the host
   process.

??? example "Conceptual backdoor RPC submission (illustrative only)"
    ```
    // Guest issues a guest-RPC command through the VMware backdoor port.
    // Real exploitation crafts the DnD message body; details omitted.
    rpci_send("tools.capability.dnd_version 3")
    rpci_send(<crafted DnD transfer message with mismatched length/offset>)
    // host DnD parser performs an out-of-bounds access on a VMX heap buffer
    ```

??? example "Shape of the trusted-length pattern (conceptual)"
    ```c
    // Representative: host trusts guest 'len'/'off' from the DnD message.
    memcpy(host_buf + off, msg->data, msg->len);  // off/len unchecked
    ```

The published material is intentionally high level (a patch-diff analysis rather
than a turnkey exploit); the takeaway is that the fix adds the missing
validation on the DnD message fields.

## Detection

!!! warning "Telemetry signals"
    - **VMX process crashes:** `vmware-vmx` access violations / core dumps on the
      host, especially correlated with DnD or clipboard activity, recorded in the
      per-VM `vmware.log`.
    - **vmware.log:** anomalous guest-RPC / DnD protocol entries, repeated DnD
      version negotiation, or backdoor channel errors from a single VM.
    - **Host EDR:** unexpected child processes spawned by `vmware-vmx`, or the VMX
      process performing actions outside its normal profile after a burst of DnD
      traffic.
    - **Behavioral:** a guest driving DnD/C&P far more aggressively than a human
      user would — indicative of fuzzing or exploit attempts against the backdoor.

## Mitigation

!!! note "Patch and hardening"
    - **Patch (per VMSA-2016-0019):** VMware Workstation Pro/Player **12.5.2**;
      VMware Fusion Pro/Fusion **8.5.2**.
    - **Config workaround:** on Workstation Pro and Fusion, the issue cannot be
      exploited if **both** drag-and-drop and copy-and-paste are disabled. (This
      workaround is not available on Workstation Player.) Disable host
      integration features that the workload does not need.
    - **Defense in depth:** isolate untrusted guests; do not run untrusted VMs on
      a host with shared clipboard / shared folders enabled.

## References

- [VMSA-2016-0019 (VMware advisory)](https://www.vmware.com/uk/security/advisories/VMSA-2016-0019.html)
- [Full Disclosure: VMSA-2016-0019 (seclists)](https://seclists.org/fulldisclosure/2016/Nov/68)
- [ISC SANS diary: CVE-2016-7461](https://isc.sans.edu/diary/CVE20167461+VMware+Workstation+and+Fusion+updates+address+critical+outofbounds+memory+access+vulnerability/21711)
- [McAfee Labs: Analyzing a patch of a VMware VM escape](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/analyzing-patch-of-a-virtual-machine-escape-on-vmware/)
