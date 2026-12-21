# Time-of-check time-of-use (TOCTOU)

> A race in which a resource's state is validated (check) and then acted upon (use), but an attacker changes the resource in the window between the two operations so the action hits an unintended target.

## Mechanism

!!! note
    **CWE-367** ("Time-of-check Time-of-use (TOCTOU) Race Condition"): *the product performs
    a state verification before using a resource, but the resource's state can change between
    the check and the use, invalidating the results of the check.* The bug is an **atomicity
    violation** — check and use are two separate, non-atomic operations referring to the
    resource by an **indirect name** (a path string) rather than by a stable handle. Because
    the name is resolved twice, an attacker who controls the namespace (e.g. a directory they
    can write to) can swap what the name points at — classically by replacing a regular file
    with a **symlink** — between the two resolutions.

    The canonical pattern is `access()`-then-`open()` in a **setuid** program: `access()`
    checks against the *real* UID to be "polite", but `open()` runs with the *effective*
    (privileged) UID, so winning the race makes the privileged process open a file the
    unprivileged user could never open directly.

## Walkthrough

The vulnerable pattern (straight from CWE-367's example): a privileged program checks
permission with the caller's real UID, then opens the file with its effective UID.

```c
/* VULNERABLE: setuid-root helper */
if (access(file, W_OK) == 0) {     /* CHECK: real-UID permission test */
    f = fopen(file, "w+");          /* USE: opens with effective (root) UID */
    operate(f);                     /* attacker's privileged write */
}
```

The exploit loops, flipping `file` between a file the user owns and a symlink to a
protected target, racing the gap between `access()` and `fopen()`:

```sh
# attacker shell: keep swapping the path between check and use
touch /tmp/race/ownedfile          # passes access(W_OK)
while true; do
  ln -sf /tmp/race/ownedfile   /tmp/race/target   # check sees a writable file
  ln -sf /etc/passwd           /tmp/race/target   # use follows symlink to root file
done
# meanwhile run the setuid victim in a tight loop against /tmp/race/target
```

When the symlink points at the owned file during `access()` and at `/etc/passwd` during
`fopen()`, the privileged process opens `/etc/passwd` for writing.

??? example "Why a single run rarely wins — and how attackers widen the window"
    The race window can be sub-microsecond, so naive looping has a low hit rate. Practical
    TOCTOU exploits enlarge or stall the window: filesystem-maze symlinks that force the
    kernel to spend time resolving a deep path during the *use* (so the swap has time to
    land), `inotify`/`ptrace`-based scheduling so the swap fires exactly between syscalls,
    or memory/FS pressure to slow the victim. (Kernel-side races use the same idea — see
    *EXPRACE*, which extends the window with interrupts.)

!!! warning
    `access()` before `open()` is the textbook TOCTOU footgun, but the pattern recurs widely:
    `stat()`-then-`open()`, `lstat()`-then-`unlink()`, checking a file's owner/mode then
    reopening by name, "create a temp file if it doesn't exist" (`tmpnam`/`mktemp` →
    `open`), and verifying then loading a config/binary by path. Any check-by-name followed
    by use-by-name across a yield point is suspect.

## Detection

- Static analysis / linters flag `access()`+`open()`, `mktemp`+`open`, and similar
  check-then-use-by-name sequences.
- At runtime, audit setuid binaries that follow attacker-writable paths; an unexpected
  symlink resolution in an `strace` (path differs between two syscalls) is a tell.

## Mitigation

- **Operate on handles, not names**: `open()` the resource *once*, then validate the open
  file descriptor with `fstat()` — never re-resolve the path.
- Open with `O_NOFOLLOW` (and `O_CREAT|O_EXCL` for new files) so symlinks/pre-existing
  files cannot be substituted.
- **Drop privileges** before touching user-controllable files (set effective UID/GID to the
  real UID) so the check and use carry the same authority — eliminating the `access()` trick.
- Use a private, non-attacker-writable directory, or hold a lock across the whole operation.

## References

- [CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition — MITRE](https://cwe.mitre.org/data/definitions/367.html)
