# n_gsm TTY use-after-free (CVE-2023-31436)

> Race condition in the Linux `n_gsm` GSM 0710 line discipline where concurrent `GSMIOC_SETCONF` ioctls free and re-read `struct gsm_dlci`, yielding a use-after-free during mux restart — the real CVE for this n_gsm DLCI UAF is **CVE-2023-6546**, not CVE-2023-31436.

## Mechanism

!!! warning
    **CVE ID correction.** The title alias `CVE-2023-31436` does **not**
    describe an n_gsm bug. Per NVD, CVE-2023-31436 is an out-of-bounds
    write in the QFQ packet scheduler `net/sched/sch_qfq.c`
    (`qfq_change_class`, `lmax` exceeding `QFQ_MIN_LMAX`) — an entirely
    different subsystem. The n_gsm DLCI use-after-free this page actually
    describes is tracked as **CVE-2023-6546**. We document the verified
    n_gsm bug and flag the mislabel rather than repeat it.

!!! note
    The `n_gsm` line discipline (`drivers/tty/n_gsm.c`) implements the
    3GPP **GSM 07.10 / 0710** multiplexing protocol, layering multiple
    logical channels (DLCIs — Data Link Connection Identifiers) over one
    serial/tty link. Each channel is a `struct gsm_dlci`; the mux itself
    is `struct gsm_mux` (`gsm`), with `gsm->dlci[0]` the control channel.

    The `GSMIOC_SETCONF` ioctl reconfigures a live mux. Reconfiguration
    tears the mux down and rebuilds it, and teardown runs through
    `gsm_cleanup_mux()`, which frees DLCI objects and clears their
    slots to `NULL`.

    The bug is a **race condition leading to use-after-free**. When two
    threads invoke `GSMIOC_SETCONF` on the *same* tty fd with the gsm
    line discipline enabled:

    - Thread 2 caches the DLCI pointer **before** taking the mux mutex:
      `struct gsm_dlci *dlci = gsm->dlci[0];`
    - Thread 1 takes `mutex_lock(&gsm->mutex)`, frees the DLCI objects
      and sets the slots to `NULL`, then releases the lock.
    - Thread 2 finally acquires the mutex and dereferences its stale
      cached pointer — e.g. `dlci->dead = true;` — touching freed memory.

    The invariant violated: **"a pointer read out of a shared structure
    must be re-validated under the lock that protects that structure."**
    `gsm_cleanup_mux()` read `gsm->dlci[0]` outside the critical section,
    so the freed/NULLed slot and the locally cached pointer diverged.

    The upstream fix (commit `3c4f8333b582`) moves the
    `dlci = gsm->dlci[0]` assignment to *after* `mutex_lock(&gsm->mutex)`,
    closing the window so the pointer is only read once the lock
    guarantees the DLCI has not been concurrently freed.

## Walkthrough

Conceptual trigger for the race (authorized testing only):

1. Open a pty/serial master and switch its line discipline to gsm:

    ```c
    int ldisc = N_GSM0710;
    ioctl(fd, TIOCSETD, &ldisc);   // enable n_gsm on the tty
    ```

2. From **two threads sharing the same `fd`**, hammer the reconfigure
   ioctl so one thread is freeing the mux while the other re-enters:

    ```c
    struct gsm_config cfg = { /* ... */ };
    // thread A and thread B both loop on:
    ioctl(fd, GSMIOC_SETCONF, &cfg);
    ```

   The reconfigure path restarts the mux; `gsm_cleanup_mux()` frees
   `gsm->dlci[0]` in one thread while the other thread still holds a
   pre-lock copy of that pointer.

3. The losing thread dereferences the freed `struct gsm_dlci`
   (`dlci->dead = true;`), the use-after-free.

!!! note
    Because `struct gsm_dlci` is freed and the attacker controls timing
    plus tty input, the freed slab object can be reclaimed by a
    same-size spray (e.g. heap-grooming techniques used against tty
    objects). Once the freed DLCI is overlapped with attacker-controlled
    data, the subsequent field write/derefs become a controllable
    primitive — the standard UAF-to-LPE path for tty-subsystem bugs.

The fix's effect (commit `3c4f8333b582`, "tty: n_gsm: Fix UAF in
gsm_cleanup_mux") in pseudo-diff form:

```c
- struct gsm_dlci *dlci = gsm->dlci[0];
  ...
  mutex_lock(&gsm->mutex);
+ dlci = gsm->dlci[0];   // read only after the lock is held
  ...
  mutex_unlock(&gsm->mutex);
```

Reading the pointer under the lock means a concurrent
`gsm_cleanup_mux()` cannot have freed it between the read and the use.

## Detection

- **Reachability:** historically the gsm line discipline could be
  attached by unprivileged users; distros that gate `n_gsm` behind
  `CAP_NET_ADMIN` / module-blocklisting remove the local attack surface.
- **Runtime:** KASAN flags this directly as a use-after-free read/write
  inside `gsm_cleanup_mux` during concurrent `GSMIOC_SETCONF`.
- **Behavioural:** an unprivileged process opening a tty, setting
  `N_GSM0710`, and issuing `GSMIOC_SETCONF` from multiple threads is
  anomalous outside cellular-modem userland.

## Mitigation

- Patch to a kernel containing commit `3c4f8333b582` (the authoritative
  fix; the same family of n_gsm races is also tracked under
  CVE-2023-6546).
- Blocklist the `n_gsm` module where GSM 0710 muxing is unused.
- Require `CAP_NET_ADMIN` to attach the gsm line discipline so the race
  is unreachable from unprivileged code.

## References

- [Linux commit 3c4f8333b582 — tty: n_gsm: Fix UAF in gsm_cleanup_mux](https://github.com/torvalds/linux/commit/3c4f8333b582487a2d1e02171f1465531cde53e3)
- [CVE-2023-6546 — GSM 0710 tty multiplexor race condition (GitHub Advisory GHSA-v727-f437-6cxx)](https://github.com/advisories/GHSA-v727-f437-6cxx)
- [CVE-2023-31436 — NVD (sch_qfq, the bug the alias actually names)](https://nvd.nist.gov/vuln/detail/CVE-2023-31436)
