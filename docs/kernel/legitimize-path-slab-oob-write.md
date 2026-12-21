# legitimize_path slab OOB write (CVE-2022-0185)

> A heap/slab out-of-bounds write in the Linux Filesystem Context API, caused by an integer underflow in legacy mount-parameter parsing, reachable by an unprivileged user via user namespaces.

## Mechanism

!!! note
    The Filesystem Context API (`fs/fs_context.c`) lets the kernel collect mount parameters for filesystems that still use the legacy options interface. In `legacy_parse_param()`, a length check intended to keep accumulated parameter data within a single 1-page slab buffer was computed with unsigned arithmetic of the form `len > PAGE_SIZE - 2 - size`. When `size` grows large (near a page), `PAGE_SIZE - 2 - size` **underflows** to a huge unsigned value, so the bounds check always passes and an over-long parameter is copied past the end of the allocation — a controlled slab [out-of-bounds write](slab-oob-write-via-mount-option-parsing.md). The security boundary is crossed because the path is reachable by an *unprivileged* user: `unshare(CLONE_NEWNS|CLONE_NEWUSER)` grants namespaced `CAP_SYS_ADMIN`, enough to drive `fsopen`/`fsconfig` mount parsing.

## Walkthrough

Drawn from the public NVD entry, the oss-sec disclosure, and the Crusaders of Rust / willsroot.io writeups. Conceptual only.

??? example "Conceptual sequence (from public writeups)"
    1. An unprivileged process creates a new user + mount namespace, obtaining namespaced `CAP_SYS_ADMIN`.
    2. It opens a filesystem context for a legacy-options filesystem and feeds mount parameters that accumulate `size` close to a page.
    3. A final over-long parameter triggers the underflowed bounds check, so the copy writes beyond the page-sized slab object — the OOB write primitive.

??? example "Bug class, not a recipe"
    The patched check rewrites the comparison so the addition `size + len + 2 > PAGE_SIZE` cannot underflow. Weaponization in the public kCTF writeup additionally relied on shaping neighboring slab objects and an [arbitrary write primitive](../primitive/arbitrary-write-primitive.md) — those details are intentionally omitted here.

## Detection

- **Unprivileged namespace + mount activity.** The defining signal is an unprivileged process calling `unshare`/`clone` with `CLONE_NEWUSER|CLONE_NEWNS` and then issuing `fsopen`/`fsconfig`/`fspick`/mount syscalls. Audit with `auditd` rules on these syscalls, or eBPF/Falco/Tracee/Tetragon process+syscall telemetry.
- **Container escape context.** In container hosts, watch for in-container processes performing new-userns creation followed by filesystem-context mount parameter spraying — a common escape pattern for this CVE.
- **Crash and sanitizer telemetry.** Exploitation that misses produces `kernel: BUG`, slab corruption messages, or, on instrumented kernels, `KASAN: slab-out-of-bounds Write` near `legacy_parse_param`. Anomalies in the `kmalloc-32`/page-sized slab caches (`/proc/slabinfo`) can accompany grooming.
- **Behavioral baselines.** Most workloads never create unprivileged user namespaces; alert on first-seen userns creation by non-system processes.

## Mitigation

- **Patch.** Fixed in 5.4.173, 5.10.93, 5.15.16, 5.16.2 (and distro backports). Update to a patched kernel.
- **Restrict unprivileged user namespaces.** This removes the unprivileged reachability of the bug:

!!! warning
    Set `sysctl kernel.unprivileged_userns_clone=0` (Debian/Ubuntu) or `user.max_user_namespaces=0`, and prefer building with limited `CONFIG_USER_NS` exposure where workloads do not need it. This can be applied without a reboot and blocks the unprivileged path even before a kernel is patched.

- **Container hardening.** Apply seccomp profiles that block `unshare`/`clone` with new-userns flags and the `fsconfig` family for untrusted workloads; keep default-deny seccomp on container runtimes.
- **Defense in depth.** Keep KASLR enabled, run [slab freelist hardening](../mitigation/slab-freelist-hardening.md) (`CONFIG_SLAB_FREELIST_HARDENED`), and use `CONFIG_KASAN` in test fleets to catch slab OOB writes early.

## References

- [NVD — CVE-2022-0185](https://nvd.nist.gov/vuln/detail/CVE-2022-0185)
- [oss-sec disclosure — heap buffer overflow in fs_context.c](https://seclists.org/oss-sec/2022/q1/55)
- [Red Hat Bugzilla 2040358 — CVE-2022-0185](https://bugzilla.redhat.com/show_bug.cgi?id=2040358)
- [Sysdig — CVE-2022-0185 container escape](https://www.sysdig.com/blog/cve-2022-0185-container-escape)
