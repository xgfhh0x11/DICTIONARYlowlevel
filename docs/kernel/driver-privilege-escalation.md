# driver privilege escalation (CVE-2023-32832)

> A race condition in MediaTek's `video` kernel driver causes memory corruption reachable from an unprivileged context, allowing local escalation of privilege with no additional execution privileges and no user interaction.

## Mechanism

!!! note "Why a driver race condition becomes a privilege boundary break"
    On Android, vendor kernel drivers run in ring 0 but expose `ioctl`
    interfaces to ordinary apps through device nodes under `/dev`. Any code
    path that touches shared state without serialising concurrent callers
    becomes a privilege-escalation surface: the attacker holds no special
    capability, only the ability to open the device and issue concurrent
    syscalls from the untrusted-app sandbox.

    MediaTek's November 2023 bulletin describes CVE-2023-32832 verbatim as:

    > "In video, there is a possible memory corruption due to a race
    > condition. This could lead to local escalation of privilege with no
    > additional execution privileges needed. User interaction is not needed
    > for exploitation."

    The classified weakness is "concurrent execution using shared resource
    with improper synchronization (race condition)". The invariant a correct
    driver must hold is that an object's *validation* and its *use* are
    atomic with respect to other threads. When they are not, two threads
    racing the same `ioctl` open a TOCTOU window: thread A validates a
    size/pointer/handle, thread B mutates or frees the backing object, and
    thread A then operates on stale state — a double-free, use-after-free, or
    out-of-bounds write into kernel heap memory.

    Because the corruption lands in kernel address space, a controlled
    instance of it (grooming the kernel allocator so the freed/overflowed
    slot is replaced by an attacker-influenced object) yields the standard
    Android LPE primitives: arbitrary kernel read/write, then overwriting a
    `cred` struct or defeating SELinux to gain root. The "no additional
    execution privileges" wording means the entry point is reachable from the
    app sandbox, not just from a privileged service.

!!! warning "Public detail is intentionally thin"
    MediaTek's bulletins disclose the component, weakness class, severity,
    and affected chipsets but **not** the offending function, struct, race
    window, or a PoC. The reasoning above is the standard model for a driver
    race-condition LPE plus the verbatim bulletin text; treat any
    function/offset specifics as unverified until a patch diff is published.

## Walkthrough

There is no public PoC for CVE-2023-32832. The following is the generic
shape of triggering and confirming a memory-corruption driver race — adapt
only against an authorized test device.

**1. Identify the device node and ioctls.** The `video` component is reached
through its MediaTek device node; enumerate `ioctl` commands from the vendor
driver headers or disassembly, and confirm an unprivileged process can
`open()` the node (check SELinux `neverallow`/`allow` rules for the app
domain):

```sh
$ ls -lZ /dev/<mtk-video-node>
$ getenforce
Enforcing
```

**2. Race two threads on the shared object.** Spin one thread issuing the
`ioctl` that allocates/validates the shared video buffer or handle, and a
second thread issuing the call that frees or resizes it, hammering the
window so the validate-then-use sequence interleaves:

```c
// pseudo-PoC shape (not the real CVE-2023-32832 sequence)
void *racer(void *arg) {
    while (running)
        ioctl(fd, MTK_VIDEO_FREE_OR_RESIZE, &obj);   // mutator
    return NULL;
}
int main() {
    fd = open("/dev/<mtk-video-node>", O_RDWR);
    pthread_create(&t, NULL, racer, NULL);
    while (running)
        ioctl(fd, MTK_VIDEO_VALIDATE_AND_USE, &req);  // victim path
}
```

**3. Confirm corruption.** On a debug/eng kernel, KASAN reports the bug
class directly; the expected output for this CWE is a use-after-free or
out-of-bounds access in the `video` driver:

```
==================================================================
BUG: KASAN: use-after-free in <mtk_video_fn>+0x.../0x...
Read/Write of size N at addr ffffff80.... by task poc/PID
...
Freed by task poc/PID:
  kfree+...
  <mtk_video_free_fn>+...
==================================================================
```

**4. Turn corruption into LPE.** Reclaim the freed/overflowed slot with a
controllable kernel object via heap grooming, build a kernel read/write
primitive, then escalate by overwriting the calling task's `cred` (see
../kernel/cred-struct-overwrite.md and ../kernel/commit-creds.md) and
neutralising SELinux enforcement. The race only provides the initial
corruption; the rest is generic Android kernel exploitation.

## Detection

- KASAN / KFENCE on test builds flags the UAF/OOB at trigger time.
- On production devices, the only signal is the patch level: a device on a
  Security Patch Level predating the November 2023 fix is vulnerable.
- EDR/MDM posture checks: alert on apps spawning tight `ioctl` loops with
  multiple threads against vendor media device nodes.

## Mitigation

- Apply the MediaTek November 2023 patch (or any Android Security Patch
  Level >= 2023-11). Affected chipsets per the bulletin: MT6883, MT6885,
  MT6889, MT6893, MT6895, MT6983, MT6985, MT8797, MT8798 on Android 12.0 and
  13.0.
- Tighten SELinux policy so untrusted app domains cannot open vendor media
  device nodes directly.
- General hardening that blunts heap-grooming exploitation: hardened
  usercopy, slab freelist randomisation/hardening, and CONFIG_INIT_ON_FREE.

## References

- [MediaTek November 2023 Product Security Bulletin (CVE-2023-32832)](https://corp.mediatek.com/product-security-bulletin/November-2023)
