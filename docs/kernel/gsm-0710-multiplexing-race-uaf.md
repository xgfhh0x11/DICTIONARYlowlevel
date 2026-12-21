# GSM 0710 multiplexing race UAF (CVE-2023-6546)

> A race in the GSM 0710 tty multiplexor (`drivers/tty/n_gsm.c`) where two threads run the mux-cleanup path concurrently, leaving one with a stale `struct gsm_dlci` pointer it dereferences after free — a UAF leading to local privilege escalation.

## Mechanism

The n_gsm line discipline implements the 3GPP TS 27.010 (GSM 0710) multiplexing protocol over a tty. `gsm_cleanup_mux()` tears down the multiplexor's data link channels (DLCIs). The bug is a TOCTOU on a shared pointer.

!!! note
    `gsm_cleanup_mux()` read `struct gsm_dlci *dlci = gsm->dlci[0];` **before** taking `mutex_lock(&gsm->mutex)`. With two concurrent cleanup runs, Task A takes the mutex, releases the DLCIs via `gsm_dlci_release()`, nulls `gsm->dlci[i]`, and unlocks; Task B, which cached the now-stale `dlci` outside the lock, then dereferences the freed object (writing `dlci->dead = true`). The freed object is `struct gsm_dlci` for the control channel (`gsm->dlci[0]`).

!!! warning
    The fix adds no new lock — it simply moves the `dlci = gsm->dlci[0]` read to *after* `mutex_lock(&gsm->mutex)`, so the pointer is read under the same lock that frees it.

## Walkthrough

Conceptual trigger:

1. Install the line discipline on a pty: `ioctl(fd, TIOCSETD, &(int){N_GSM0710})`.
2. Activate the multiplexor with `ioctl(fd, GSMIOC_SETCONF, &conf)`.
3. Spawn two threads that both re-enter the disconnect/cleanup path (e.g. concurrent `GSMIOC_SETCONF` reconfigurations), so timing holds one thread while the other advances through `gsm_cleanup_mux()`.

The freed `struct gsm_dlci` slot is then reclaimed by a controlled spray (the public ZDI-24-020 PoC uses userfaultfd plus `add_key()`), the object's `gsm->output()` function pointer is redirected to a call primitive, and a root payload (e.g. `chmod u+s`) is run.

Fixing commit `3c4f8333b582487a2d1e02171f1465531cde53e3` — "tty: n_gsm: fix the UAF caused by race condition in gsm_cleanup_mux".

## Detection

KASAN flags the use-after-free on `struct gsm_dlci` in `gsm_cleanup_mux()`. At policy level, unexpected loading of the `n_gsm` line discipline by unprivileged processes is observable.

## Mitigation

Update to a kernel ≥ 6.5-rc7 (or the backport, e.g. 6.4.12) that reads `gsm->dlci[0]` under the mutex. Affected versions are < 6.5 including 6.5 rc1–rc6. Where patching is impossible, blacklist the `n_gsm` module.

## References

- [Fixing commit 3c4f8333b582 (.patch)](https://github.com/torvalds/linux/commit/3c4f8333b582487a2d1e02171f1465531cde53e3.patch)
- [NVD — CVE-2023-6546](https://nvd.nist.gov/vuln/detail/CVE-2023-6546)
- [ZDI-24-020 PoC](https://github.com/zerozenxlabs/ZDI-24-020)
