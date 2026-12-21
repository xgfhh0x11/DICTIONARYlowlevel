# Attacking the Windows NVIDIA Driver (Project Zero)

> Oliver Chang (Project Zero) found 16 vulnerabilities in NVIDIA's Windows kernel-mode display driver (`nvlddmkm.sys`) by fuzzing the `DxgkDdiEscape` interface and several exposed device objects reachable from user mode.

## Mechanism

!!! note
    Windows graphics drivers expose two broad attack surfaces to user-mode callers:

    1. **`DxgkDdiEscape`** — a vendor-specific ioctl tunnel callable via `D3DKMTEscape()` (part of the `dxgkrnl.sys` DDI). NVIDIA implements roughly 400 distinct escape command codes, each parsed by kernel-mode code in `nvlddmkm.sys`. The dispatch table is large, largely undocumented, and historically untested by the OS itself.
    2. **Named device objects** — `\\.\NvAdminDevice`, `\\.\UVMLiteController`, `\\.\UVMLiteProcess*`, and `\\.\NvStreamKms` — which accept `DeviceIoControl` calls directly, again routing into kernel code.

    The invariant that breaks repeatedly: **these handlers write to, or copy into, caller-supplied buffers and pointers without bounds-checking or pointer validation**, yielding write-what-where conditions, stack overflows, and kernel memory disclosure.

## Walkthrough

**Reaching the attack surface**

```c
// Via D3DKMT (user mode, no special privileges)
D3DKMT_ESCAPE escape = {0};
escape.hAdapter = adapter_handle;
escape.Type     = D3DKMT_ESCAPE_DRIVERPRIVATE;
escape.pPrivateDriverData     = attacker_buf;
escape.PrivateDriverDataSize  = attacker_buf_size;
D3DKMTEscape(&escape);   // routes to nvlddmkm DxgkDdiEscape
```

```c
// Via raw device (NvStreamKms example)
HANDLE h = CreateFileW(L"\\\\.\\NvStreamKms", GENERIC_READ|GENERIC_WRITE,
                        0, NULL, OPEN_EXISTING, 0, NULL);
DeviceIoControl(h, NVSTREAM_IOCTL_CODE, in_buf, in_len, out_buf, out_len, &ret, NULL);
```

**Bug class 1 – Stack buffer overflow in NvStreamKms (process-creation callback)**

`nvlddmkm.sys` registers a process-creation callback that copies the incoming image path with `wcscpy_s` using an incorrect length parameter. A specially crafted UNC path exceeds the fixed stack buffer. Because the driver was compiled without stack cookies (`/GS`), a ROP chain appended to the overflowing path directly controls the saved return address.

```
[stack frame]
[local wchar_t buf[MAX_PATH]]   <- wcscpy_s writes here
[return address]                 <- overwritten with ROP gadget
```

**Bug class 2 – Write-what-where in UVMLiteController**

Output handlers for certain `UVMLiteController` IOCTL codes write a fixed value (e.g. `0xffff`, `0x1f`, `0`) to `Irp->UserBuffer` without calling `ProbeForWrite` or checking the output-buffer length. Caller controls `Irp->UserBuffer` via the `lpOutBuffer` argument, enabling limited arbitrary kernel writes.

**Bug class 3 – Kernel memory disclosure**

Several `DxgkDdiEscape` handlers copy uninitialised stack or heap regions into the caller-supplied output buffer, leaking kernel pointers that defeat KASLR.

**Fuzzing approach**

Chang built a custom fuzzer targeting each of the ~400 escape codes. Input generation mutated the `pPrivateDriverData` blob; crashes were caught via kernel debugger or live-kernel monitoring. The approach yielded 16 bugs across the driver surface in a relatively short campaign, illustrating that straightforward black-box fuzzing of vendor DDI handlers is highly effective.

**Timeline**

| Date | Event |
|------|-------|
| July 2016 | Initial disclosure to NVIDIA |
| October 2016 | 14 of 16 bugs patched |
| December 2016 | Additional patch released |
| February 2017 | Remaining two bugs resolved; blog published |

## Detection

- Monitor `D3DKMTEscape` calls from non-graphics processes or processes in low-integrity sessions.
- Kernel ETW tracing on `\\.\NvAdminDevice` / `\\.\UVMLiteController` / `\\.\NvStreamKms` from unexpected callers.
- Driver Verifier (`/driver nvlddmkm.sys`) will catch many OOB accesses during testing.

## Mitigation

- Vendor: bounds-check all `DxgkDdiEscape` handlers; use `ProbeForWrite`/`ProbeForRead` on all user-supplied pointers; compile with `/GS` (stack cookies) and `/GUARD:CF`.
- OS-level: restrict named device access to `NT AUTHORITY\SYSTEM` or specific privileged SIDs where write access is not required by normal user-mode graphics stacks.
- Sandbox: ensure low-integrity renderer/GPU-process sandboxes cannot directly open named device objects (Windows AppContainer policy).

## References

- [Project Zero: Attacking the Windows NVIDIA Driver (Oliver Chang, Feb 2017)](https://projectzero.google/2017/02/attacking-windows-nvidia-driver.html)
- [NVIDIA Security Bulletin – DxgkDdiEscape vulnerabilities](https://nvidia.custhelp.com/app/answers/detail/a_id/4278)
