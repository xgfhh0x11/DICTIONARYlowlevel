# Hyper-V Reverse-RDP (Poisoned RDP) synthetic device attack
> A malicious guest acting as a poisoned RDP server exploits a path-traversal in the host RDP client (CVE-2019-0887) to escape Hyper-V Manager's enhanced-session channel to the host.

## Mechanism

!!! note
    Hyper-V Manager does not use a custom display protocol to reach a guest. When
    an administrator opens a VM console with "Enhanced Session Mode," the host
    connects to a synthetic RDP endpoint inside the guest (loopback over VMBus)
    using the same `mstscax.dll` RDP client used for ordinary remote desktops.
    This makes the **host the RDP client and the guest the RDP server** — the
    inverse of the usual trust direction, hence "Reverse RDP."

    Check Point's research showed the Windows RDP client mishandles clipboard
    file-copy data. When clipboard sharing is enabled, an RDP server can push a
    `FileGroupDescriptorW` clipboard format describing files to be copied. The
    client wrote those file names without canonicalizing them, so a server-supplied
    name containing `..\` path-traversal sequences could write attacker-controlled
    files **outside** the intended drop directory — for example into a `Startup`
    folder — yielding code execution on the client.

    The isolation boundary is crossed because the guest controls the RDP-server
    side of the enhanced-session channel. A compromised guest serves poisoned
    clipboard content; the host's `mstscax.dll` processes it with host privileges,
    so a guest-to-host write primitive becomes a guest-to-host escape. Microsoft
    initially declined to fix the standalone RDP-client bug, then patched it as
    **CVE-2019-0887** once it was shown to also break Hyper-V's isolation.

!!! warning
    This is only reachable when an administrator opens an *Enhanced Session* console
    to an untrusted guest with clipboard redirection enabled. The danger is that
    routine admin actions (opening a VM console) become the trigger.

## Walkthrough

The conceptual reproduction path mirrors the public Check Point write-up. A
malicious guest runs an RDP server that injects a crafted clipboard
`FileGroupDescriptorW` blob when the host pastes/drag-drops a file.

A traversal-laden file descriptor name (illustrative):

```
FileGroupDescriptorW entry:
  cFileName = "..\\..\\..\\..\\..\\Users\\<admin>\\AppData\\Roaming\\Microsoft\\
               Windows\\Start Menu\\Programs\\Startup\\payload.exe"
```

Pre-patch, the vulnerable client decode path wrote the file using the raw,
server-supplied relative name:

??? example "Vulnerable vs. patched decode (conceptual, from the write-up)"
    ```text
    // Pre-patch CFormatDataPacket::DecodeFormatData()
    //   builds destination path by concatenating the drop dir with the
    //   server-supplied cFileName -- no canonicalization -> traversal escapes.

    // Post-patch (CVE-2019-0887): each name is canonicalized and compared.
    canon = PathCchCanonicalize(serverFileName);
    if (canon != expectedJoin(dropDir, serverFileName))
        reject();   // "." / ".." sequences now fail the validity check
    ```

Expected effect on a vulnerable host: a file the operator never intended to
receive lands in a privileged location (e.g. the host user's `Startup` folder),
executing on next logon — code execution outside the VM.

## Detection

- Hyper-V hosts: monitor for unexpected file creation under user profile
  `Startup`, `AppData\Roaming\Microsoft\Windows\Start Menu`, or other auto-run
  paths immediately following an Enhanced Session console connection.
- RDP clipboard channel anomalies: clipboard `FileGroupDescriptorW` transfers
  containing `..` sequences are abnormal; EDR/clipboard-redirection telemetry can
  flag traversal characters in transferred file names.
- Correlate `vmconnect.exe` / `mstsc` enhanced-session activity against a guest
  that is exposing an RDP-server listener on the synthetic adapter.

## Mitigation

- Apply the July 2019 cumulative update that fixes **CVE-2019-0887** (adds
  `PathCchCanonicalize`-based validation in the clipboard decode path).
- Disable clipboard/drive redirection for Enhanced Session Mode when connecting
  to untrusted guests, or use Basic Session Mode.
- Treat opening an Enhanced Session console to an untrusted VM as a privileged
  action; segregate management of untrusted tenant VMs.

## References

- [Reverse RDP Attack: The Hyper-V Connection — Check Point Research](https://research.checkpoint.com/2019/reverse-rdp-the-hyper-v-connection/)
- [A case study in industry collaboration: Poisoned RDP vulnerability disclosure and response — Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2019/08/07/a-case-study-in-industry-collaboration-poisoned-rdp-vulnerability-disclosure-and-response/)
- [Reverse RDP Attack: Code Execution on RDP Clients — Check Point Research](https://research.checkpoint.com/2019/reverse-rdp-attack-code-execution-on-rdp-clients/)
