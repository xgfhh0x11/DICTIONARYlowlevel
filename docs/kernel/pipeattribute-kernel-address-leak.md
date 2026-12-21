# PipeAttribute kernel address leak (FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE)

> Named-pipe connection attributes are stored in a non-paged-pool attribute list and read back verbatim via `FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE`; combined with a "ghost chunk" overlap, this echoes a freed pool chunk's `Flink` (a kernel pointer) to user mode.

## Mechanism

`npfs.sys` lets a named-pipe server attach arbitrary named attributes to a connection. They are written with `NpSetAttributeInList()` (the same machinery that stores the client PID/session/computer-name) and read back, byte-for-byte, with the undocumented control code `FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE` (the engine behind `GetNamedPipeClientProcessId()`).

!!! note
    The leak primitive rests on two facts. **(1) Verbatim echo:** an attribute is stored in a pool allocation and `FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE` returns the stored bytes unchanged — so whatever happens to occupy that pool memory is disclosed to user mode. **(2) Controllable allocation size:** the attribute value's length dictates the pool chunk size, so an attacker can make the attribute storage land in a specific Dynamic Lookaside / pool bucket. The "ghost chunk" trick then engineers an *overlap*: a freed pool chunk (a "ghost") whose `LIST_ENTRY.Flink`/`Blink` still hold kernel addresses is made to physically coincide with the data region of a re-sprayed pipe. Reading the attribute (or `PeekNamedPipe`) returns those stale `Flink` bytes — a kernel-pointer infoleak that defeats kernel-ASLR and bootstraps a pool-corruption exploit.

The PID-spoofing variant (Project Zero) abuses the *write* side of the same mechanism; the kernel-address-leak variant abuses the *read* side to exfiltrate pool contents.

## Walkthrough

Conceptual sequence (as used in the Pwn2Own cldflt.sys chain):

```c
// 1. Create a named pipe whose data/attribute allocation lands in the target
//    pool bucket (e.g. a 0x1D0-byte write needs a 0x210 block).
HANDLE hServer = CreateNamedPipe(L"\\\\.\\pipe\\x", PIPE_ACCESS_DUPLEX, ...);

// 2. Free a "ghost" chunk of the SAME size so it is popped from the Dynamic
//    Lookaside and handed back to the next same-size allocation...

// 3. ...re-spray a pipe so its data region OVERLAPS the freed ghost's
//    DQE (its LIST_ENTRY still contains a kernel Flink pointer).

// 4. Read it back: the stale Flink (a kernel address) is returned to user mode.
DWORD pid;                          // GetNamedPipeClientProcessId path, or:
DeviceIoControl(hServer, FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE,
                attrName, nameLen, outBuf, outLen, &ret, NULL);
// outBuf now contains leaked kernel-pool bytes -> a kernel pointer.
```

??? example "Why the size math matters"
    "Creating a Named Pipe with 0x1D0 bytes of data requires a 0x210 block, so the
    ghost chunk is popped from the Dynamic Lookaside and returned. The DQE of this
    ghost pipe physically overlaps with the data region of the respray pipe. When
    PeekNamedPipe is called on the respray pipe, the Flink value of the ghost DQE
    (a kernel address) is leaked to user mode." The leaked pointer is used to break
    KASLR and to compute the targets for the subsequent write primitive.

!!! warning
    The leaked `Flink` points into the pool, not at a fixed image base — the exploit must derive the base/desired object from it, so the leak is paired with knowledge of pool layout it groomed.

## Detection

- Processes that rapidly create/free many same-size named pipes and then issue `FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE`/`PeekNamedPipe` are suspicious (a grooming + leak loop).
- Pool corruption telemetry / Special Pool can surface the overlap.

## Mitigation

- Segment Heap pool randomization and Low-Fragmentation-Heap randomization reduce predictable adjacency that the ghost overlap needs.
- Kernel-ASLR plus the general hardening of `npfs.sys` attribute handling; KCFG/HVCI limit what a leaked pointer enables downstream.

## References

- [Project Zero — Windows Exploitation Tricks: Spoofing Named Pipe Client PID (NpSetAttributeInList / FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE)](https://projectzero.google/2019/09/windows-exploitation-tricks-spoofing.html)
- [HITB2023HKT — Windows Kernel Security: A Deep Dive into Two Exploits Demonstrated at Pwn2Own (Thomas Imbert)](https://conference.hitb.org/hitbsecconf2023hkt/materials/D2T1%20-%20Windows%20Kernel%20Security%20-%20A%20Deep%20Dive%20into%20Two%20Exploits%20Demonstrated%20at%20Pwn2Own%20-%20Thomas%20Imbert.pdf)
