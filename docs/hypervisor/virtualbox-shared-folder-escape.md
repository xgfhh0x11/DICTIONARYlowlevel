# VirtualBox shared-folder escape (cooperating VMs)

> A VirtualBox guest-to-host issue where two cooperating guests with write access to one shared folder race the host's path-traversal check (`vbsfPathCheckRootEscape`) so a rename desyncs the resolved path, letting a guest open files outside the shared folder on the host filesystem.

## Mechanism

!!! note
    A shared folder lets a guest read/write a host directory subtree. The isolation
    invariant is that the host *normalizes* a guest-supplied path and proves it stays
    under the shared-folder root before opening it — so `base/a/b/c/../../../foo`
    must resolve under `base`, never escape it. The host check
    `vbsfPathCheckRootEscape()` assumes the directory hierarchy is **static** while it
    walks the components, i.e. that `base/a/b/c/../../..` is equivalent to `base`. That
    assumption is a **TOCTOU**: on Linux a concurrent rename can move a directory
    *between* the check and the actual `open`, so `..` segments resolve against a
    different tree than the one validated — a path-resolution race crossing the
    shared-folder boundary into the rest of the host filesystem. Exploitation needs two
    cooperating guests (or two threads) writing the same shared folder: one traverses,
    the other renames.

## Walkthrough

Public reference: Exploit-DB 41597 "Cooperating VMs can Escape from Shared Folder".
Conceptual, already-public path:

1. Two guests (VM A and VM B) both have write access to the same host shared folder
   rooted at `base`.
2. VM A repeatedly opens a deep path with `..` segments designed to climb out, e.g.
   `base/a/b/c/../../../foo`.
3. VM B concurrently renames an intermediate directory, e.g. moves `base/a/b/c` to
   `base/c_`, exactly while VM A's request is being resolved.
4. The host validated the path against the *old* hierarchy, but `..` now resolves
   against the *new* one, so VM A's open lands at `base/../../foo` — i.e. `foo`
   outside the shared folder, anywhere on the host filesystem the VM process can
   reach.
5. Win the race repeatedly to read/write arbitrary host files within the host
   process's privileges.

!!! warning
    Public, patched issue documented for the bug class. This is a logic/TOCTOU race,
    not memory corruption; no host offsets are involved.

??? example "Why the static-hierarchy assumption is unsafe"
    ```
    check:  base / a / b / c / ../ ../ ../ foo   ==>  proven under base   (time T0)
    rename:           base/a/b/c  ->  base/c_                              (time T1)
    open:   base / a / b / c / ../ ../ ../ foo   ==>  base/../../foo       (time T2)
    ```

## Detection

- Host side: shared-folder opens that resolve outside the shared root; auditing the
  realpath of every opened file against the configured root.
- Behavioral: concurrent rename storms plus deep `..`-laden path opens from
  cooperating guests are anomalous for normal file access.

## Mitigation

- Apply Oracle's VirtualBox fix that resolves the shared-folder path atomically /
  re-checks after open (or opens via `openat`/`O_NOFOLLOW`-style component-wise
  resolution) so renames cannot desync the check.
- Do not give untrusted (or mutually untrusted, cooperating) guests write access to a
  shared folder; prefer read-only or no shared folder.
- Keep symlink creation in shared folders disabled (the default) and run the VM
  process deprivileged.

## References

- Exploit-DB 41597 — "Oracle VM VirtualBox - Cooperating VMs can Escape from Shared Folder": https://www.exploit-db.com/exploits/41597
