# MSSKSRV.sys streaming service LPE (CVE-2023-36802)

> Object type confusion in Microsoft Kernel Streaming Server (mskssrv.sys) that lets a small `FsContextReg` be processed as a much larger `FsStreamReg`, yielding kernel OOB read/write and an in-the-wild local SYSTEM escalation.

## Mechanism

!!! note
    The Microsoft Kernel Streaming Server (`mskssrv.sys`, historically
    referred to as MSSKSRV) virtualizes camera/frame-server devices. A
    user-mode client opens a device handle and drives state through a set
    of `IOCTL_FRAMESERVER_*` control codes. Each handle carries a
    `FsContext2` field that the driver populates with a per-handle object.

    The bug is a classic **object type confusion**. Two distinct object
    types can be attached to the same handle:

    - `FsContextReg` — a *context registration* object, **0x78 bytes**.
    - `FsStreamReg` — a *stream registration* object, **0x1d8 bytes**.

    `IOCTL_FRAMESERVER_INIT_CONTEXT` initializes `FsContext2` with the
    small `FsContextReg`. A later `IOCTL_FRAMESERVER_PUBLISH_RX` (and the
    sibling `PUBLISH_TX` / `CONSUME_RX` / `CONSUME_TX` paths) calls
    `FSRendezvousServer::PublishRx()`, which fetches the handle's object
    via `FindObject()` and *assumes* it is an `FsStreamReg`. It then reads
    and writes fields at offsets valid for a 0x1d8-byte object even though
    the underlying allocation is only 0x78 bytes.

    Because the driver dereferences `FsStreamReg` fields (pointers, MDL
    references in `FSStreamReg::PublishRx()` / `FSStreamReg::GetStats()` /
    `FSFrameMdl::UnmapPages()`) that live *past* the end of the real
    allocation, the attacker controls adjacent pool memory and turns the
    confusion into a controlled kernel out-of-bounds read/write. The
    invariant the code violated: **"the object referenced by a handle is
    the type the operation expects."** Nothing checked the type tag
    before use.

    The September 2023 patch added exactly that check: `FindObject()` was
    replaced by `FSRendezvousServer::FindStreamObject()`, which verifies
    the object's type field is set to `2` (stream) and returns `FALSE`
    for any other object, breaking the confusion.

## Walkthrough

The intended exploitation path (as reconstructed by Google Project Zero
from the in-the-wild sample) is:

1. Open a handle to the frame-server device exposed by `mskssrv.sys`.

2. Allocate the *wrong* small object on the handle:

    ```c
    // FsContext2 <- FsContextReg (0x78 bytes)
    DeviceIoControl(hDev, IOCTL_FRAMESERVER_INIT_CONTEXT,
                    inBuf, inLen, outBuf, outLen, &bytes, NULL);
    ```

3. Trigger the confused path on the *same* handle:

    ```c
    // PublishRx() treats FsContext2 as FsStreamReg (0x1d8 bytes)
    DeviceIoControl(hDev, IOCTL_FRAMESERVER_PUBLISH_RX,
                    inBuf, inLen, outBuf, outLen, &bytes, NULL);
    ```

    `FSRendezvousServer::PublishRx()` reads `FsStreamReg` fields out of
    bounds, treating neighbouring non-paged pool as object data.

4. Groom the pool so that the bytes immediately following the 0x78-byte
   `FsContextReg` are attacker-controlled. The confused field accesses
   then become a controlled OOB read and a controlled OOB write.

5. Convert the OOB write into a privilege primitive. The public analysis
   describes decrementing the current thread's `PreviousMode` to `0`.
   `PreviousMode == KernelMode` makes the kernel treat subsequent
   `NtReadVirtualMemory` / `NtWriteVirtualMemory` calls as trusted,
   skipping the user/kernel address validation — an arbitrary kernel
   read/write primitive.

6. Use the read/write to walk the active process list, locate the
   `System` process `EPROCESS`, copy its `Token` pointer over the
   attacker process's `Token`, and spawn a SYSTEM shell.

!!! warning
    CVE-2023-36802 was exploited **in the wild** and added to the CISA
    Known Exploited Vulnerabilities (KEV) catalog. It frequently appeared
    alongside `CVE-2023-36761` (Word information disclosure) in
    intrusion chains. Treat any unpatched pre-September-2023 Windows
    10/11 / Server 2019/2022 host as a confirmed-exploitable LPE target.

Affected platforms reported by Microsoft/MSRC include Windows 10 (1809,
21H2, 22H2), Windows 11 (21H2, 22H2), and Windows Server 2019 / 2022.

## Detection

- **Patch state:** confirm the September 2023 cumulative update is
  installed; the fix ships in `mskssrv.sys` with `FindStreamObject`.
- **Driver telemetry:** a low-privileged process opening the
  frame-server device and issuing `IOCTL_FRAMESERVER_INIT_CONTEXT`
  immediately followed by `IOCTL_FRAMESERVER_PUBLISH_RX` on the same
  handle is anomalous for normal camera clients.
- **Post-exploitation:** token-swap LPEs surface as a process whose
  token suddenly matches the SYSTEM token while its parent is a normal
  user process; EDR `PreviousMode`/token-integrity checks catch the
  common payload stage rather than the bug itself.

## Mitigation

- Apply the September 2023 Patch Tuesday update (the authoritative fix).
- Where camera virtualization is unused, attack-surface reduction on the
  Kernel Streaming frame-server device limits reachability.
- Generic kernel hardening (HVCI/VBS, kernel CFG) raises the cost of the
  `PreviousMode`/token primitive but does not address the root confusion.

## References

- [CVE-2023-36802: Microsoft Streaming Service Proxy EoP — Project Zero 0-days In-the-Wild RCA](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2023/CVE-2023-36802.html)
- [CVE-2023-36802 — Wiz Vulnerability Database](https://www.wiz.io/vulnerability-database/cve/cve-2023-36802)
