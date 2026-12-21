# Timer subsystem arbitrary read (CVE-2017-18344)

> Create a POSIX timer with an out-of-range `sigev_notify`, then read `/proc/PID/timers` to make `show_timer()` index a global string array out of bounds and leak kernel memory.

## Mechanism

!!! note
    This is an out-of-bounds (global) read in the POSIX timers subsystem,
    `kernel/time/posix-timers.c`. A user creates a timer with `timer_create()`, passing a
    `struct sigevent` whose `sigev_notify` field is the signal-delivery mode. The sanity check
    in `good_sigevent()` only validated the `SIGEV_THREAD_ID` path; when `SIGEV_THREAD_ID` was
    **not** set, it accepted any arbitrary `sigev_notify` value instead of restricting it to the
    legal set. The stored, unvalidated value is later used in `show_timer()` (reached by reading
    `/proc/PID/timers`) to index a small global array of method strings,
    `nstr[notify & ~SIGEV_THREAD_ID]`. A large crafted `sigev_notify` runs the index past the
    array end, and the code dereferences a pointer-sized value from out-of-bounds global memory,
    leaking it into the `/proc` output.

## Walkthrough

1. Build `struct sigevent ev` with `ev.sigev_notify` set to a large value (out of the legal
   range; leave `SIGEV_THREAD_ID` clear so the broken validation path is taken).
2. `timer_create(clockid, &ev, &timerid)` — `good_sigevent()` fails to reject the bad value, so
   the timer is created with the attacker-controlled notify value stored.
3. Read `/proc/<pid>/timers`, which invokes `show_timer()`.
4. Inside `show_timer()`, the offending index `nstr[notify & ~SIGEV_THREAD_ID]` reads ~8 bytes
   out of bounds of the global notify-method string array; the value is rendered into the proc
   output, leaking kernel memory.
5. Repeat with different `sigev_notify` values to walk adjacent kernel memory — useful for
   defeating KASLR or leaking sensitive data.

!!! warning
    Only affects kernels built with both `CONFIG_POSIX_TIMERS` and
    `CONFIG_CHECKPOINT_RESTORE` (the latter exposes `/proc/PID/timers`). Introduced by commit
    `57b8015e` (3.10), fixed by commit `cef31d9af908` ("posix-timer: Properly check
    sigevent->sigev_notify", 4.15-rc4).

## Detection

Monitor for unprivileged reads of `/proc/*/timers` combined with anomalous `timer_create`
usage carrying out-of-range `sigev_notify` values.

## Mitigation

- Update to a kernel ≥ 4.15-rc4 (or backport of `cef31d9af908`), which validates the legal
  `sigev_notify` modes in `good_sigevent()`.
- Where feasible, build without `CONFIG_CHECKPOINT_RESTORE` to remove the `/proc/PID/timers`
  exposure.

## References

- [CVE-2017-18344: Exploiting an arbitrary-read vulnerability in the Linux kernel timer subsystem (xairy)](https://xairy.io/articles/cve-2017-18344)
- [posix-timer: Properly check sigevent->sigev_notify (kernel commit cef31d9)](https://github.com/torvalds/linux/commit/cef31d9af908243421258f1df35a4a644604efbe)
