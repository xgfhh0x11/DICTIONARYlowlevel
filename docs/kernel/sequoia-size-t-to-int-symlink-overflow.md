# Sequoia size_t-to-int symlink overflow (CVE-2021-33909)

> A size_t-to-int conversion in Linux's seq_file path handling lets an unprivileged user drive an out-of-bounds kernel write by reading a mount entry for a multi-gigabyte directory path, achieving local root.

## Mechanism

!!! note
    The violated invariant is "a length used for pointer arithmetic must remain a faithful, non-negative measure of the buffer." In `fs/seq_file.c`, the seq buffer grows (doubling, via `vmalloc`) as needed when rendering an entry such as a line of `/proc/self/mountinfo`. The unsigned 64-bit `size_t` length of a path can exceed `INT_MAX`; when it flows into helpers like `seq_read`/`dentry_path` that treat the size as a **signed `int`**, the value wraps negative. Subsequent prepend/copy logic then computes a destination far **before** the start of the allocated buffer and writes there — a controlled out-of-bounds write below a `vmalloc`'d region.

Qualys (who named it "Sequoia") showed that by building a directory path whose total length exceeds ~1GB and then reading its mountinfo line, the kernel writes the 10-byte string `"//deleted"` to an offset of roughly -2GB-10B from the buffer base. The bug was introduced in 2014 (commit `058504ed`, "fs/seq_file: fallback to vmalloc allocation") and affects kernels 3.16 through 5.13.x before 5.13.4.

## Walkthrough

The public Qualys advisory describes the trigger as constructing an enormous path, mounting it so it appears in mountinfo, then reading it.

??? example "Conceptual trigger (logical only)"
    ```text
    1. In an unprivileged user namespace, mkdir a deeply nested chain of
       directories so the cumulative path length grows past 1 GB.
    2. bind-mount (or FUSE-mount) that path so it produces a mountinfo line
       whose rendered length exceeds INT_MAX.
    3. open("/proc/self/mountinfo") and read it, forcing seq_file to render
       the oversized path.
    4. The size_t->int wrap makes prepend() write "//deleted" out of bounds,
       below the vmalloc buffer.
    ```

Logical steps:

1. Create the >1GB nested directory structure (unprivileged user namespaces make this reachable without root).
2. Mount it so the path is reflected in `/proc/self/mountinfo`.
3. Read mountinfo to drive the rendering and the wrap.
4. Shape the out-of-bounds write into control of kernel state. Qualys combined it with other primitives to reach root; see [arbitrary-write-primitive](../primitive/arbitrary-write-primitive.md) and [commit-creds](commit-creds.md) for the escalation pattern.

## Detection

- Alert on processes creating extremely deep directory hierarchies or paths near/over 1GB in length — anomalous for normal workloads.
- Monitor unprivileged user-namespace creation (`unshare`/`clone` with `CLONE_NEWUSER`) followed by mount activity and reads of `/proc/self/mountinfo`.
- Falco/auditd rules (Sysdig published Sequoia-specific Falco rules) can flag the deep-mkdir-then-mount pattern.
- KASAN kernels report the OOB write in seq_file rendering paths.

## Mitigation

!!! warning
    The only complete fix is patching: update to a kernel >= 5.13.4 (or a backport) that corrects the size_t/int handling in `fs/seq_file.c`. The Qualys-listed sysctl mitigations only block their specific exploit chain, not the underlying bug.

- Partial, exploit-specific hardening: set `kernel.unprivileged_userns_clone=0` (where supported) to remove the unprivileged-namespace path, and `kernel.unprivileged_bpf_disabled=1` to remove a common escalation aid.
- Defense-in-depth: [slab-freelist-hardening](../mitigation/slab-freelist-hardening.md), KASLR, and SMAP/SMEP raise the cost of converting the OOB write into code execution.

## References

- [Qualys — Sequoia: A Local Privilege Escalation Vulnerability in Linux's Filesystem Layer (CVE-2021-33909)](https://blog.qualys.com/vulnerabilities-threat-research/2021/07/20/sequoia-a-local-privilege-escalation-vulnerability-in-linuxs-filesystem-layer-cve-2021-33909)
- [oss-security — CVE-2021-33909: size_t-to-int vulnerability in Linux's filesystem layer](https://www.openwall.com/lists/oss-security/2021/07/20/1)
- [Sysdig — Mitigating CVE-2021-33909 Sequoia with Falco](https://www.sysdig.com/blog/cve-2021-33909-sequoia-falco-linux-filesystem)
