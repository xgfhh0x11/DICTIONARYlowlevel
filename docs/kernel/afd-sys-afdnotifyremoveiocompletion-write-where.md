# AFD.sys AfdNotifyRemoveIoCompletion write-where (CVE-2023-21768)

> A missing `ProbeForWrite` in `afd!AfdNotifyRemoveIoCompletion` lets a user-mode caller pass a kernel pointer that the driver writes to, giving a constrained arbitrary write that is upgraded to full read/write via the I/O Ring primitive.

## Mechanism

!!! note "Root cause: a kernel write to a user-supplied pointer without validating it is user-mode"
    `AFD.sys` (the Ancillary Function Driver for WinSock) exposes a notification
    IOCTL serviced by `AfdNotifyRemoveIoCompletion`. The handler receives a
    user-controlled input structure whose field at offset `0x18` is a pointer the
    driver writes to when an I/O completion is dequeued — it stores the number of
    entries removed (effectively the constant `1`) at that address.

    The invariant a kernel driver must enforce on any output pointer that originated
    in user mode is: validate it with `ProbeForWrite` (or check `PreviousMode`)
    before dereferencing, so a caller cannot make the kernel write to a *kernel*
    address. The vulnerable build performed the write **unconditionally**, omitting
    `ProbeForWrite` on the `PreviousMode != 0` (user-mode caller) path. This is an
    untrusted-pointer dereference (CWE-822): a low-privileged process supplies a
    kernel address and the kernel obligingly writes to it — a write-what-where with
    a fixed-ish value.

## Walkthrough

Gabriel Landau's public root-cause analysis shows the patch added the standard
`PreviousMode`/`ProbeForWrite` gate. Conceptually, the patched logic is:

```c
/* patched: validate the user pointer before writing to it */
if (PreviousMode == 0) {                 /* kernel-mode caller: trusted */
        *out_ptr = entries_removed;      /* field_0x18 */
} else {                                 /* user-mode caller: must probe */
        ProbeForWrite(out_ptr, sizeof(*out_ptr), 1);
        *out_ptr = entries_removed;
}
```

In the pre-patch binary the `else`/`ProbeForWrite` branch is absent, so the write
fires for user-mode callers regardless of where `out_ptr` points.

??? example "Driving the write and upgrading it with I/O Ring"
    The write only fires when a completion is actually dequeued, so the exploit:

    1. Associates an `IoCompletion` (completion port) object with the AFD socket and
       queues a record via `NtSetIoCompletion`, ensuring the internal
       `KeRemoveQueueEx`/remove succeeds and triggers the vulnerable store.
    2. Points the `0x18` field at a chosen kernel address, causing the value `1` to
       be written there. This is a constrained primitive (writes a small fixed
       value), so it is aimed at a kernel `_IORING_OBJECT`:
       - First, set the object's `RegBuffersCount` to `1`.
       - Then, set its `RegBuffers` pointer to a user-mode address holding forged
         `nt!_IOP_MC_BUFFER_ENTRY` descriptors.
    3. With a registered buffer table that points wherever the attacker wants, the
       documented I/O Ring APIs (`BuildIoRingReadFile` / `BuildIoRingWriteFile`)
       perform arbitrary kernel reads and writes.

    The arbitrary R/W is then used to locate the SYSTEM process (PID 4) token and
    swap it into the attacker's process, escalating to `NT AUTHORITY\SYSTEM` —
    analogous to Linux `commit_creds`-style token replacement.

!!! warning "PreviousMode is the crux"
    The bug is not that the field is writable, but that the driver never
    distinguished a kernel caller (`PreviousMode == 0`) from a user caller. The fix
    is a single added validation; everything else about the handler is unchanged.
    Affected: Windows 11 21H2/22H2 and Windows Server 2022; fixed in the January
    2023 cumulative update.

## Detection

- **EDR / kernel telemetry**: a low-integrity or standard-user process opening a
  handle to `\Device\Afd` and issuing the notify IOCTL with an output pointer that
  resolves to a kernel-space address (`>= 0x8000000000000000` on x64) is the core
  anomaly.
- **I/O Ring abuse**: correlate AFD notify activity with `NtCreateIoRing` /
  `NtSubmitIoRing` usage and registered buffers pointing at suspicious user
  addresses — public PoCs (e.g. the widely shared GitHub releases) follow exactly
  this sequence, so behavioral signatures on the AFD-IOCTL → IoRing chain are
  effective.
- **Token swap**: post-exploitation, an unexpected process whose primary token now
  matches the SYSTEM (PID 4) token is the privilege-escalation indicator EDRs key
  on.
- **Crash signature**: misfired attempts produce a `KMODE_EXCEPTION_NOT_HANDLED` /
  bugcheck inside `afd.sys` writing to an invalid kernel address.

## Mitigation

- **Vendor patch**: install the Microsoft January 2023 security update that adds the
  `ProbeForWrite` check to `AfdNotifyRemoveIoCompletion` (MSRC advisory for
  CVE-2023-21768). This is the authoritative fix.
- **Hardening**: enable HVCI / Kernel-mode Hardware-enforced Stack Protection and
  keep KASLR intact to raise the cost of the arbitrary-R/W → token-theft step;
  restrict local logon and apply standard LPE-reduction policy.
- **Exploit-chain mitigation**: where supported, monitoring/blocking abuse of the
  I/O Ring registered-buffer primitive limits the post-bug capability that turns
  this constrained write into full kernel R/W.

## References

- [NVD: CVE-2023-21768](https://nvd.nist.gov/vuln/detail/CVE-2023-21768)
- [Gabriel Landau — Pwning the Windows Ancillary Function Driver for WinSock (afd.sys)](https://cra.sh/public_html/strlcpy3/cve-2023-21768-pwning-windows-ancillary-function-driver-for-winsock-afdsys)
- [ghidriff — Diffing afd.sys / CVE-2023-21768](https://clearbluejar.github.io/ghidriff/docs/guides/Diffing%20afd.sys%20-%20CVE-2023-21768/)
- [MSRC: CVE-2023-21768 advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-21768)
