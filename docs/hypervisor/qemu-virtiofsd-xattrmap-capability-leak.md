# QEMU virtiofsd xattrmap capability leak (CVE-2021-20263)

> With virtiofsd's `xattrmap` option in use, the `security.capability` extended attribute was not dropped when a file was modified, so a guest could keep file capabilities on a rewritten executable — turning a normal write into a privilege-retention primitive.

## Mechanism

!!! note "Why the boundary breaks"
    On Linux, the `security.capability` extended attribute stores **file
    capabilities** — the privileges a binary gains when executed. A core kernel
    safety rule is that **writing to a file drops `security.capability`**, so an
    attacker cannot overwrite a trusted capability-bearing binary's contents
    while keeping its privileges. virtiofsd serves guest filesystem operations
    from the host and added an `xattrmap` feature that remaps/renames xattr
    namespaces between guest and host (e.g. prefixing user xattrs). The flaw:
    when `xattrmap` was active, the name translation interfered with the
    drop-on-write logic, so `security.capability` **persisted across a guest
    write** instead of being cleared. The violated invariant is that **any layer
    that intermediates xattr access must preserve the kernel's
    drop-privileged-xattr-on-modify guarantee; remapping attribute names must not
    bypass it**. Impact: a guest unprivileged user overwrites the body of a
    capability-bearing executable in the shared filesystem while its file
    capabilities remain attached, yielding a modified privileged executable —
    local privilege escalation in the guest. It is the capability sibling of the
    set-id ownership flaw in
    [qemu-virtiofsd-sgid-file-ownership-flaw.md](qemu-virtiofsd-sgid-file-ownership-flaw.md),
    and conceptually parallels capability-retention escalation in
    [../kernel/overlayfs-userns-capability-privesc.md](../kernel/overlayfs-userns-capability-privesc.md).

## Walkthrough

Conceptual reconstruction from the public advisory and virtiofsd fix; logical
steps only.

1. The host runs virtiofsd with the **`xattrmap`** option configured to remap
   xattr namespaces for the shared export.
2. Inside the guest, an unprivileged user opens a file that carries
   `security.capability` and writes to it (modifying its contents).
3. Because the xattrmap path interferes with capability dropping, the
   `security.capability` xattr is **not** cleared on write. The guest now has an
   executable with attacker-chosen contents that still grants the original file
   capabilities — privilege escalation.

??? example "Conceptual fix"
    The fix ensures the privileged xattr is still dropped on modify regardless of
    name remapping:

    ```c
    /* always honor the kernel's drop-on-write for security.capability, */
    /* mapping the *unprefixed* name so the clear is not bypassed         */
    ```

    > "The new 'xattrmap' option may cause the 'security.capability' xattr in
    > the guest to not drop on file write, potentially leading to a modified,
    > privileged executable in the guest." — NVD CVE-2021-20263

## Detection

- **Capability integrity:** Periodically enumerate `security.capability` on
  shared-export binaries (`getcap -r`) and compare against a known-good baseline;
  an executable whose contents changed but whose file capabilities persisted is
  the primary signal.
- **Config audit:** Flag virtiofsd instances launched with `xattrmap` on an
  unpatched build as exposed.
- **Telemetry:** Correlate guest write events to capability-bearing files in the
  export with unchanged `security.capability` afterward.

## Mitigation

- **Patch:** Update virtiofsd / QEMU to a build that drops `security.capability`
  on write even when `xattrmap` is configured.
- **Avoid the exposure:** If patching is not yet possible, do not enable
  `xattrmap`, and mount shared trees `nosuid` so file capabilities are not
  honored on execution from the guest side.
- **Least privilege:** Run virtiofsd unprivileged under seccomp/namespace
  confinement; avoid exporting directories containing capability-bearing
  executables to untrusted guests.
- **Baseline monitoring:** Maintain a capability baseline (`getcap -r`) on shared
  exports and alert on drift.

## References

- [NVD — CVE-2021-20263](https://nvd.nist.gov/vuln/detail/CVE-2021-20263)
- [Red Hat — CVE-2021-20263](https://access.redhat.com/security/cve/cve-2021-20263)
- [Red Hat Bugzilla #1935323](https://bugzilla.redhat.com/show_bug.cgi?id=1935323)
