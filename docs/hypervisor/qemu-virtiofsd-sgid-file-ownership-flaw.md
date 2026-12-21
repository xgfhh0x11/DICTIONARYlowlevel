# QEMU virtiofsd SGID file ownership flaw (CVE-2022-0358)

> virtiofsd could create files in a shared directory without correctly clearing the SGID bit / honoring directory group-inheritance semantics, letting an unprivileged guest user obtain files owned by an unintended (e.g. root) group — a privilege-escalation primitive across the guest/host file boundary.

## Mechanism

!!! note "Why the boundary breaks"
    virtiofsd is the host-side daemon backing virtio-fs: it performs filesystem
    operations on the host on behalf of the guest, translating guest requests
    (create, write, setattr) into host syscalls inside the shared directory
    tree. On a normal Unix filesystem, when a directory has the **set-group-ID
    (SGID)** bit set, newly created files inherit the directory's group, and the
    kernel clears SGID on write by a non-group member to prevent privilege
    retention. virtiofsd reimplements file creation in user space, so it is
    responsible for reproducing those kernel semantics faithfully. The flaw:
    when creating files, the daemon did not correctly drop/clear the SGID bit or
    apply group ownership the way the kernel would for an unprivileged caller.
    The violated invariant is that **a file-server acting on behalf of a less
    privileged principal must reproduce the host kernel's SGID-clearing and
    group-inheritance rules exactly; any divergence lets the caller obtain a
    file with group ownership it could not get directly**. Practical impact: a
    guest unprivileged user creates a file in an SGID directory and ends up with
    a file owned by a privileged group (such as the `root` group), or an
    executable that retains SGID — a stepping stone to privilege escalation in
    the guest and potentially on the host that shares the directory. This is the
    permission-translation analogue of capability-leak bugs like
    [qemu-virtiofsd-xattrmap-capability-leak.md](qemu-virtiofsd-xattrmap-capability-leak.md);
    compare the namespace privilege pattern in
    [../kernel/overlayfs-userns-capability-privesc.md](../kernel/overlayfs-userns-capability-privesc.md).

## Walkthrough

Conceptual reconstruction from the public advisory and virtiofsd fix; logical
steps only.

1. The host exports a directory via virtio-fs where an **SGID directory** owned
   by a privileged group is reachable in the shared tree.
2. An unprivileged guest user creates a file inside it. virtiofsd performs the
   host-side create but does not faithfully clear SGID / re-derive group
   ownership as the kernel would for that unprivileged identity.
3. The resulting file is owned by the unintended group (e.g. `root` group). The
   guest user now holds a file with group access it should never have obtained —
   usable to reach group-readable/writable resources or to plant a privileged
   executable.

??? example "Conceptual hardening in the fix"
    The fix tightens mode handling on create so SGID is dropped for unprivileged
    callers, matching kernel behavior:

    ```c
    /* drop SGID (and clear set-id bits) when the creator is not a member  */
    /* of the target group, mirroring the host kernel's create semantics    */
    ```

    > "A local guest user can create files in the directories shared by
    > virtio-fs with unintended group ownership ... could allow a malicious
    > unprivileged user inside the guest to gain access to resources accessible
    > to the root group." — NVD / Red Hat, CVE-2022-0358

## Detection

- **Ownership anomalies:** Files appearing in virtio-fs shared trees with a
  group owner the creating guest identity should not be able to set (especially
  privileged groups) are the primary signal; periodic `find -group <priv>` audits
  of shared exports surface them.
- **SGID-retained executables:** New SGID-bit executables in shared directories
  not produced by an administrator are suspicious; integrity monitoring
  (AIDE/Tripwire) on the export flags them.
- **Telemetry:** virtiofsd create/setattr operations that result in set-id bits
  for unprivileged guest principals can be logged and alerted on.

## Mitigation

- **Patch:** Update to a fixed virtiofsd / QEMU build (6.2.0-7 and later vendor
  errata) that correctly drops SGID and re-derives group ownership on create.
- **Restrict the export:** Do not share directories that contain SGID
  directories owned by privileged groups; mount shared trees `nosuid,nodev` and,
  where possible, with no SGID directories reachable by the guest.
- **Run unprivileged:** Run virtiofsd under a dedicated unprivileged user and a
  restrictive seccomp/namespace sandbox so even a mis-owned file maps to a
  low-privilege host identity.
- **Defense in depth:** Treat any user-space file server as security-sensitive
  for set-id semantics; review create/chmod/setattr paths against kernel rules.

## References

- [NVD — CVE-2022-0358](https://nvd.nist.gov/vuln/detail/CVE-2022-0358)
- [Red Hat — CVE-2022-0358](https://access.redhat.com/security/cve/cve-2022-0358)
- [Red Hat Bugzilla #2044863](https://bugzilla.redhat.com/show_bug.cgi?id=2044863)
