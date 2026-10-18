# Block low integrity images

> A Windows process-mitigation policy that refuses to map any executable image whose file carries a Low mandatory integrity label, cutting off DLL-loading from low-IL-writable locations.

## Mechanism

!!! note
    Windows attaches a *mandatory integrity label* (an integrity SID in the
    object's SACL) to files. Content produced by a Low integrity-level (IL)
    process — most importantly the AppContainer / Protected-Mode browser cache
    and downloads — is written with a **Low** label. The image-load policy
    enforces an invariant: *the loader must never map an image whose backing
    file is Low-labeled into a medium/high-IL process.* This closes a classic
    sandbox-escape pattern where a Low-IL renderer drops a malicious DLL into a
    world-readable directory and then tricks a higher-privilege process into
    loading it (planting / search-order hijack). Because the check is performed
    by the kernel image loader at section-creation time, it covers `LoadLibrary`,
    delay-load, and manifest/SxS activation paths uniformly — userland string
    sanitization is not relied upon.

The flag lives in `PROCESS_MITIGATION_IMAGE_LOAD_POLICY`:

```cpp
typedef struct _PROCESS_MITIGATION_IMAGE_LOAD_POLICY {
  union {
    DWORD Flags;
    struct {
      DWORD NoRemoteImages : 1;
      DWORD NoLowMandatoryLabelImages : 1;   // <-- this technique
      DWORD PreferSystem32Images : 1;
      DWORD AuditNoRemoteImages : 1;
      DWORD AuditNoLowMandatoryLabelImages : 1;
      DWORD ReservedFlags : 27;
    } DUMMYSTRUCTNAME;
  } DUMMYUNIONNAME;
} PROCESS_MITIGATION_IMAGE_LOAD_POLICY, *PPROCESS_MITIGATION_IMAGE_LOAD_POLICY;
```

`NoLowMandatoryLabelImages` set to `0x1` "prevent[s] the process from loading
images that have a Low mandatory label, as written by low IL."

## Walkthrough

Enable it for the calling process at startup (it should be applied before
images are loaded; mitigations are most effective during process init):

```cpp
#include <windows.h>
#include <processthreadsapi.h>

int main(void) {
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY p = {0};
    p.NoLowMandatoryLabelImages = 1;        // refuse Low-labeled images

    BOOL ok = SetProcessMitigationPolicy(
        ProcessImageLoadPolicy,             // PROCESS_MITIGATION_POLICY value
        &p, sizeof(p));

    printf("SetProcessMitigationPolicy=%d gle=%lu\n", ok, GetLastError());
    return 0;
}
```

Expected output on a supported build (Windows 10 / Server 2016+):

```
SetProcessMitigationPolicy=1 gle=0
```

A subsequent attempt to `LoadLibrary` a DLL written by a Low-IL process then
fails. You can manufacture a Low-labeled file with `icacls` and observe the
denial:

```
> icacls evil.dll /setintegritylevel Low
> rundll32 evil.dll,Entry      (from the hardened process)
... fails: STATUS_ACCESS_DENIED / ERROR_ACCESS_DENIED at load time
```

The same policy can be applied at **spawn** time (so it is active before the
first DLL maps) via `UpdateProcThreadAttribute` with
`PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` and the
`PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON` bit in
the 64-bit mitigation mask passed to `CreateProcess`.

!!! warning
    This only inspects the file's integrity label, not its signature or
    contents. A malicious DLL placed in a Medium-labeled location is not
    blocked — pair it with `NoRemoteImages`, code/binary signature policy, and
    `PreferSystem32Images` for defense in depth.

## Detection

Set `AuditNoLowMandatoryLabelImages = 1` (instead of, or alongside, the
enforcing bit) to log would-be blocks without failing the load. Image-load
mitigation events surface in the Security-Mitigations / Win32k operational
channels and via WDAC/audit tooling, letting you find apps that depend on
Low-labeled images before enforcing.

## Mitigation

This *is* a mitigation. To weaken/bypass it an attacker must get their payload
written with a Medium-or-higher label (e.g. via a separate elevation or a
write primitive in a Medium-IL helper), or target a process that has not opted
in. Always-on enforcement at create-time is harder to bypass than a
post-init `SetProcessMitigationPolicy` call.

## References

- [PROCESS_MITIGATION_IMAGE_LOAD_POLICY (winnt.h) — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_image_load_policy)
- [SetProcessMitigationPolicy (processthreadsapi.h) — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy)
