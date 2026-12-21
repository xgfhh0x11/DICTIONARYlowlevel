# _TOKEN privilege bitmap overwrite (data-only privesc)

> Instead of swapping a whole access token, flip the `Enabled` privilege bitmap inside the existing `_TOKEN` so latent privileges such as `SeDebugPrivilege`/`SeTcbPrivilege` become active — a minimal data-only Windows privilege escalation.

## Mechanism

!!! note "Why enabling a present-but-disabled privilege is enough"
    A Windows access token (`nt!_TOKEN`) carries the security context of a
    process. Its privilege state lives in a `_SEP_TOKEN_PRIVILEGES`
    structure at offset **`+0x40`** inside `_TOKEN`, and it is just three
    64-bit bitmaps:

    - **`Present`** — which privileges the token *holds* (LUID bit set).
    - **`Enabled`** — which of those are *currently active*.
    - **`EnabledByDefault`** — which are turned on at logon.

    The invariant the OS relies on is `Enabled ⊆ Present`: a check like
    `SeSinglePrivilegeCheck()` walks these bitmaps and grants the
    operation only when the corresponding bit is set in **`Enabled`**.

    Crucially, many sensitive privileges (e.g. `SeDebugPrivilege`,
    `SeTcbPrivilege`, `SeLoadDriverPrivilege`) are frequently already
    **Present** in administrative/service tokens but left **disabled**
    (`Enabled` bit clear) — which is exactly what `whoami /priv` shows as
    "Disabled". Because the privilege is already present, the kernel will
    honor it the moment its `Enabled` bit is set. There is **no token
    swap, no reference-count fixup, no object header to repair**: a single
    8-byte write that makes `Enabled` equal `Present` flips every held
    privilege to active.

    This is the appeal of the data-only variant. Compared with stealing a
    whole SYSTEM token (which changes object pointers and must preserve
    the `_EX_FAST_REF` reference count), flipping the bitmap mutates one
    field that no integrity check re-validates. With `SeDebugPrivilege`
    you can open and inject into any process; with `SeTcbPrivilege` you
    act as part of the OS — both are practical paths to full SYSTEM.

## Walkthrough

This is a data-only post-exploitation primitive: you already have a
kernel write (and ideally read) primitive from some bug, and you point it
at your own process's token.

### 1. Locate the current process token

Find the current `_EPROCESS` (e.g. via `PsGetCurrentProcess` resolved
through a leak, or by walking from `KPRCB`), then read the `Token`
field, which is an `_EX_FAST_REF` (the low 3/4 bits are a reference
count and must be masked off):

```
kd> dt nt!_EPROCESS Token
   +0x4b8 Token : _EX_FAST_REF       ; offset is build-specific

kd> ? poi(<EPROCESS>+0x4b8) & 0xFFFFFFFFFFFFFFF0
Evaluate expression: 0xffff... = <TOKEN address>
```

### 2. Inspect the privilege bitmaps

```
kd> dt nt!_TOKEN <TOKEN> Privileges
   +0x040 Privileges : _SEP_TOKEN_PRIVILEGES

kd> dt nt!_SEP_TOKEN_PRIVILEGES <TOKEN>+0x40
   +0x000 Present        : 0x0000001f`f2ffffbc
   +0x008 Enabled        : 0x0000000000000800     ; almost nothing on
   +0x010 EnabledByDefault : 0x0000000000000800
```

Here `Present` advertises many privileges but `Enabled` has only one bit
set — the disabled-but-present situation.

### 3. Make Enabled == Present (one or two writes)

The fields are at `+0x40` (`Present`) and `+0x48` (`Enabled`). Copy
`Present` over `Enabled` (and optionally over `EnabledByDefault` at
`+0x50`):

```
kd> eq <TOKEN>+0x48 0x0000001ff2ffffbc      ; Enabled  = Present
kd> eq <TOKEN>+0x50 0x0000001ff2ffffbc      ; EnabledByDefault = Present
```

Equivalent shape with a runtime arbitrary-write primitive
(`KernelWrite(addr, qword)`):

```c
ULONG64 present = KernelRead(token + 0x40);   // _SEP_TOKEN_PRIVILEGES.Present
KernelWrite(token + 0x48, present);           // Enabled        = Present
KernelWrite(token + 0x50, present);           // EnabledByDefault = Present
```

Writing the all-ones mask (`0xFFFFFFFFFFFFFFFF`) into both `Present` and
`Enabled` is a coarser variant that turns on every defined privilege.

### 4. Confirm and use

Back in userland the change is immediately visible:

```
C:\> whoami /priv
SeDebugPrivilege            ...   Enabled
SeTcbPrivilege              ...   Enabled
SeLoadDriverPrivilege       ...   Enabled
```

From here, `SeDebugPrivilege` lets you open `winlogon`/`lsass` and
migrate to a SYSTEM context, and `SeImpersonate`/`SeTcb` give equivalent
escalation paths — completing privilege escalation without ever
replacing the token object.

## Detection

- A token whose `Enabled` mask suddenly equals `Present` (or is
  `0xFFFFFFFFFFFFFFFF`) for a low-integrity process is anomalous; a
  driver/EDR can periodically reconcile `Enabled ⊆ EnabledByDefault` for
  unprivileged processes.
- Sudden appearance of `SeDebugPrivilege`/`SeTcbPrivilege` as *Enabled*
  on a non-service process, with no preceding `AdjustTokenPrivileges`
  call, indicates direct kernel tampering.

## Mitigation

- Eliminate the underlying kernel read/write primitive (this technique
  presupposes one); HVCI/VBS and kernel CFG raise the cost of obtaining
  it.
- Hypervisor-based token integrity / token protection can detect
  out-of-band edits to `_SEP_TOKEN_PRIVILEGES`.
- Note that whole-token theft is a sibling technique; see access token
  theft via arbitrary kernel R/W for the swap-the-pointer variant.

## References

- [ired.team — How kernel exploits abuse tokens for privilege escalation](https://www.ired.team/miscellaneous-reversing-forensics/windows-kernel-internals/how-kernel-exploits-abuse-tokens-for-privilege-escalation)
- [hasherezade — Starting with Windows Kernel Exploitation part 3: stealing the Access Token](https://hshrzd.wordpress.com/2017/06/22/starting-with-windows-kernel-exploitation-part-3-stealing-the-access-token/)
