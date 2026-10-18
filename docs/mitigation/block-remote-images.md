# Block remote images

> A Windows process-mitigation policy that prevents a process from mapping executable images that reside on a remote device such as a UNC share, removing network-path DLL hijack surface.

## Mechanism

!!! note
    The Windows image loader resolves DLL names through a search order that can
    reach remote paths (UNC `\\server\share\...`, mapped network drives, WebDAV).
    An attacker who controls a network location the victim's search order
    touches can serve a malicious `.dll`/`.exe` over the wire — a remote
    DLL-planting / search-order-hijack primitive that also enables NTLM-relay
    and "living off the land" loads. The `NoRemoteImages` policy enforces a
    simple invariant: *the kernel image loader refuses to create an executable
    section from any file backed by a remote device.* Because the decision is
    made at section creation in the kernel, it covers every load path
    (`LoadLibrary`, delay-load, SxS/manifest activation, `CreateProcess` image
    mapping) and cannot be defeated by path-canonicalization tricks in user
    mode.

The flag is the first bit of `PROCESS_MITIGATION_IMAGE_LOAD_POLICY`:

```cpp
typedef struct _PROCESS_MITIGATION_IMAGE_LOAD_POLICY {
  union {
    DWORD Flags;
    struct {
      DWORD NoRemoteImages : 1;              // <-- this technique
      DWORD NoLowMandatoryLabelImages : 1;
      DWORD PreferSystem32Images : 1;
      DWORD AuditNoRemoteImages : 1;
      DWORD AuditNoLowMandatoryLabelImages : 1;
      DWORD ReservedFlags : 27;
    } DUMMYSTRUCTNAME;
  } DUMMYUNIONNAME;
} PROCESS_MITIGATION_IMAGE_LOAD_POLICY, *PPROCESS_MITIGATION_IMAGE_LOAD_POLICY;
```

Per Microsoft, `NoRemoteImages` set to `0x1` "prevent[s] the process from
loading images from a remote device, such as a UNC share."

## Walkthrough

Opt the calling process in at startup:

```cpp
#include <windows.h>
#include <processthreadsapi.h>

int main(void) {
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY p = {0};
    p.NoRemoteImages = 1;                    // refuse images from remote devices

    BOOL ok = SetProcessMitigationPolicy(
        ProcessImageLoadPolicy, &p, sizeof(p));

    printf("SetProcessMitigationPolicy=%d gle=%lu\n", ok, GetLastError());
    return 0;
}
```

Expected output (Windows 10 / Server 2016+):

```
SetProcessMitigationPolicy=1 gle=0
```

Now any attempt to load a DLL from a UNC path is denied at map time:

```
> rundll32 \\attacker\share\payload.dll,Entry   (from the hardened process)
... fails: ERROR_ACCESS_DENIED — the image is on a remote device
```

To make the policy active *before* the process's first DLL load, set it at
spawn time. `UpdateProcThreadAttribute` takes
`PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` with a 64-bit mask; the relevant bit
is `PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON`:

```cpp
SIZE_T sz = 0;
InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
auto al = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, sz);
InitializeProcThreadAttributeList(al, 1, 0, &sz);

DWORD64 mask = PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON;
UpdateProcThreadAttribute(al, 0,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mask, sizeof(mask), NULL, NULL);
// pass `al` via STARTUPINFOEX to CreateProcess(... EXTENDED_STARTUPINFO_PRESENT ...)
```

!!! warning
    "Remote" is judged by the device type of the backing file, not by where the
    process believes the path points. A remote share mounted and then accessed
    through a local junction is still remote. Conversely, this does **not** stop
    *local* planting — combine with `NoLowMandatoryLabelImages` and
    `PreferSystem32Images`.

## Detection

Set `AuditNoRemoteImages = 1` to log attempted remote loads without blocking
them. The audit events let you discover legitimate dependencies on network
paths before flipping enforcement on, avoiding self-inflicted breakage.

## Mitigation

As a mitigation it is bypassed only by getting the payload onto a *local*
volume (defeating the remote criterion) or by attacking a process that never
opted in. Enforcing the bit always-on at `CreateProcess` time via the
mitigation mask is strictly stronger than a post-init policy set.

## References

- [PROCESS_MITIGATION_IMAGE_LOAD_POLICY (winnt.h) — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_image_load_policy)
- [SetProcessMitigationPolicy (processthreadsapi.h) — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy)
