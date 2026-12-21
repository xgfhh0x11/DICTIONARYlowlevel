# Named pipe client PID spoofing (impersonation trick)

> NPFS records the client PID once, at connect time, from the connecting thread — so by controlling which process opens the pipe (or by supplying an Extended Attribute buffer via SMB), an attacker makes a server read an arbitrary `ClientProcessId`, defeating PID-based access checks.

## Mechanism

!!! note
    When a client opens the server end of a named pipe, `NPFS.SYS` snapshots
    connection attributes into the pipe's connection object. The client process
    ID is set in NPFS's create path (`NpCreateClientEnd`) and, in the normal
    case, comes from the connecting thread via `PsGetThreadProcessId()`. A
    server later reads it back with `GetNamedPipeClientProcessId`, which under
    the hood issues an undocumented
    `FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE` File-System-Control request and pulls
    the value out of the stored attribute list.

    Two facts make this exploitable:

    1. **The PID is fixed at connect time, and is the *connecting* process —
       not whoever later reads/writes the pipe.** Nothing forces the process
       that does the I/O to match the process that opened the handle. So an
       attacker can have a *different* (e.g. high-privileged or recycled) PID
       recorded than the one actually talking to the server.

    2. **The attribute list is populated through a generic mechanism
       (`NpSetAttributeInList`) that can be driven by a caller-supplied Extended
       Attribute (EA) buffer.** NPFS only takes the PID/session from the current
       process when no EA buffer is provided. If an EA buffer *is* supplied, the
       driver reads `ClientProcessId`, `ClientComputerName`, and
       `ClientSessionId` from it instead. The driver guards this with an
       `AccessMode != KernelMode` check intended to let only the in-kernel SMB
       server set those attributes — but that guard can be reached, e.g. by
       redirecting an NTFS mount point / reparse to NPFS so the request arrives
       as if from the SMB server (Windows 10 1709+).

    The security impact: third-party (and some first-party) services treat the
    named-pipe client PID as an authentication signal — "only process X may call
    me" — and look it up with `GetNamedPipeClientProcessId`. Because that PID is
    attacker-influenceable, such checks can be bypassed without ever running as
    the trusted process.

## Walkthrough

James Forshaw's writeup presents several techniques; the most broadly usable
ones need no SMB or admin rights.

1. **PID recycling.** Spawn the *target's* expected program repeatedly until the
   OS hands you the PID you want, then open the pipe from that process so NPFS
   records the desired `ClientProcessId`:

```csharp
while (true) {
    using (var p = Process.Start("target.exe")) {
        if (p.Id == 65276) break;   // desired PID acquired
        p.Kill();
    }
}
// open the server pipe from the process now holding PID 65276
```

2. **Cross-process handle passing.** Create/connect the pipe in one process to
   bake in its PID, then `DuplicateHandle` the pipe handle into another process
   (e.g. a child) and do the actual I/O there. The recorded client PID stays the
   one from the opener, which you can then recycle. Forshaw notes this "should
   work in a sandbox if the named pipe can be opened" and needs no SMB.

3. **EA-buffer spoof over SMB / mount-point redirect.** Supply an EA buffer when
   opening the pipe so NPFS copies an arbitrary PID straight into the attribute
   list:

```csharp
EaBuffer ea = new EaBuffer();
ea.AddEntry("ClientComputerName", "FAKE\0", EaBufferEntryFlags.None);
ea.AddEntry("ClientProcessId", 1234, EaBufferEntryFlags.None);
ea.AddEntry("ClientSessionId", new byte[8], EaBufferEntryFlags.None);
// open \\127.0.0.1\pipe\target with this EA via the loopback SMB path /
// an NTFS mount-point reparse into NPFS so AccessMode appears as KernelMode
```

   The server then reads the forged `ClientProcessId`:

```c
// server side
HANDLE hPipe = /* connected pipe */;
ULONG clientPid = 0;
GetNamedPipeClientProcessId(hPipe, &clientPid);   // returns 1234 (spoofed)
```

??? example "Why the server is fooled"
    `GetNamedPipeClientProcessId` does not re-derive the PID from the live
    connection — it returns the value cached at connect time via
    `FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE`. Whether that cached value came from
    `PsGetThreadProcessId()` of a recycled PID, or from an attacker EA buffer,
    the server cannot tell the difference. A check like
    "`if (OpenProcess(clientPid)` is signed/trusted) then allow" is therefore
    satisfied by a process the attacker chose, not the one issuing requests.

## Detection

- A server relying on client PID for authorization should additionally verify
  the caller's *token* via `ImpersonateNamedPipeClient` + token/SID checks,
  which cannot be spoofed the same way; absence of impersonation in a
  PID-gated service is the real exposure.
- Telemetry: rapid spawn/kill loops of a specific image (PID recycling) and
  pipe opens carrying non-default EA buffers (`ClientProcessId` /
  `ClientComputerName` attributes from a non-SMB caller) are anomalous.

## Mitigation

- Do not use the named-pipe client PID as a security boundary. Authenticate
  with the client's access token: `ImpersonateNamedPipeClient`, then check the
  impersonated SID/integrity level/`TokenLinkedToken`.
- If a PID is needed for correlation only, treat it as untrusted hint data.
- Restrict who can reach the pipe via a tight pipe DACL and a unique,
  unpredictable pipe name so an attacker cannot pre-connect.

## References

- [Project Zero (James Forshaw) - Windows Exploitation Tricks: Spoofing Named Pipe Client PID](https://projectzero.google/2019/09/windows-exploitation-tricks-spoofing.html)
- [HackTricks - Named Pipe Client Impersonation](https://book.hacktricks.xyz/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation)
