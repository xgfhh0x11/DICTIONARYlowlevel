# n_hdlc TTY race-condition LPE (CVE-2017-2636)

> A double-free in the `n_hdlc` TTY line discipline, reachable by any unprivileged user via `TIOCSETD`, turned into kernel code execution with an SMEP bypass.

## Mechanism

!!! note
    `drivers/tty/n_hdlc.c` keeps a single "carry-over" pointer, `n_hdlc.tbuf`,
    that holds the last transmit buffer (`struct n_hdlc_buf`) whose write to the
    underlying TTY failed. The intent is: on the next `n_hdlc_send_frames()`
    call, re-send `tbuf` before pulling new frames from `tx_buf_list`.

    The bug is unsynchronized access to that one pointer. Two code paths touch
    it concurrently:

    - `n_hdlc_send_frames()` — runs from the TTY write/wakeup path; on a failed
      send it stores the buffer in `tbuf`, and on the next pass it puts the
      `tbuf` buffer back onto `tx_free_buf_list`.
    - `flush_tx_queue()` — runs from `TCFLSH`/flush; it also walks the queue and
      can move the same buffer onto `tx_free_buf_list`.

    Because neither path holds a lock that protects `tbuf` against the other,
    the buffer pointed to by `tbuf` can be linked onto `tx_free_buf_list`
    **twice**. The duplicate then surfaces as a classic double-free when
    `n_hdlc_release()` walks the free list at close time and frees each entry.

    The buffers are large: `struct n_hdlc_buf` is allocated out of the
    `kmalloc-8192` slab, which makes the freed object easy to reclaim with a
    second, attacker-controlled object of the same cache class. A double-free of
    an 8 KiB chunk gives the attacker two references to one slab object — the
    primitive that the exploit converts into a controlled overlap and, finally,
    a hijacked function pointer.

    Critically, the line discipline auto-loads: opening `/dev/ptmx` and calling
    `ioctl(fd, TIOCSETD, &N_HDLC)` is enough for an unprivileged user to pull in
    the `n_hdlc` module (`CONFIG_N_HDLC=m` on RHEL/Fedora/SUSE/Debian/Ubuntu),
    so no special hardware or capability is required.

## Walkthrough

The PoC drives the race from two threads synchronized on a `pthread_barrier`,
then frees the object and reclaims it with a sprayed payload.

1. Open a pseudoterminal master and set the HDLC line discipline:

```c
int ldisc = N_HDLC;                 /* 13 */
int ptmd = open("/dev/ptmx", O_RDWR);
ioctl(ptmd, TIOCSETD, &ldisc);      /* auto-loads n_hdlc.ko */
```

2. Force a failed transmit so a buffer lands in `n_hdlc.tbuf`. The PoC suspends
   output, writes a frame (which cannot drain), then races a flush against the
   resume:

```c
ioctl(ptmd, TCXONC, TCOOFF);        /* suspend output -> send will fail */
write(ptmd, buf, len);              /* buffer parked in tbuf */

/* thread A */ ioctl(ptmd, TCFLSH, TCIOFLUSH);  /* flush_tx_queue()     */
/* thread B */ ioctl(ptmd, TCXONC, TCOON);      /* resume -> send_frames */
```

   When both run at once, `flush_tx_queue()` and `n_hdlc_send_frames()` both
   link the `tbuf` buffer onto `tx_free_buf_list`.

3. Trigger the double-free by closing the master, which runs
   `n_hdlc_release()` over the now-corrupt free list:

```c
close(ptmd);                        /* n_hdlc_release() double-frees */
```

4. Reclaim the freed 8 KiB chunk. The published exploit sprays `sk_buff`
   data: it sends ~7500-byte UDP datagrams to a local socket so that the
   `skb_shared_info` (which carries `ubuf_info` with a `callback` function
   pointer) is allocated in `kmalloc-8192`, and it also uses `add_key()` to
   place fully attacker-controlled 8 KiB payloads in the same cache. Reading the
   free-list ordering, "packets number 12, 13, 14 and 15 are likely to be
   exploitable."

??? example "SMEP bypass via the ubuf_info callback"
    Instead of building a full ROP chain, the exploit overwrites
    `skb_shared_info` so that `ubuf_info.callback` points at the kernel symbol
    `native_write_cr4()`. When the skb is released,
    `skb_release_data()` invokes the callback and passes a controlled value as
    the first argument — i.e. it calls `native_write_cr4(value)` with the SMEP
    bit cleared. With SMEP disabled, the next iteration redirects control to a
    userspace payload that runs `commit_creds(prepare_kernel_cred(0))`.
    The race must be won twice: once to disable SMEP, once to execute the
    userland payload.

Expected result: an unprivileged process spawns a root shell:

```text
$ ./pwn
[+] Setting N_HDLC line discipline...
[+] Racing flush vs send_frames...
[+] Double free triggered, reclaiming chunk...
[+] Hijacked ubuf_info.callback -> native_write_cr4 (SMEP off)
[+] commit_creds(prepare_kernel_cred(0))
# id
uid=0(root) gid=0(root)
```

## Detection

- Treat any setting of `N_HDLC` (line discipline 13) via `TIOCSETD` on a
  pseudoterminal by a non-serial workload as suspicious — most fleets never use
  HDLC. Audit `ioctl` with `TIOCSETD` (e.g. via auditd or an LSM/eBPF hook).
- Watch for on-demand load of `n_hdlc.ko` by unprivileged processes; module
  auto-load from an unexpected ldisc request is a strong signal.
- Kernel logs showing slab double-free / list corruption splats around
  `n_hdlc_release` indicate exploitation attempts on unpatched kernels.

## Mitigation

- Apply the upstream fix: it removes the racy `n_hdlc.tbuf` pointer entirely and
  uses a standard kernel linked list protected by a spinlock, so the errored
  buffer is re-queued safely instead of being double-linked.
- Blacklist the module where HDLC is unused: `install n_hdlc /bin/true` in
  `modprobe.d` blocks the auto-load attack surface.
- Set `kernel.modules_disabled=1` (or restrict ldisc auto-loading via
  `dev.tty.ldisc_autoload=0`, added later) to stop unprivileged ldisc loads.
- General hardening that blunts the exploit chain: keep SMEP/SMAP enabled,
  enable hardened usercopy and `slab_nomerge`, and restrict `add_key` quota.

## References

- [Alexander Popov — CVE-2017-2636: Exploit the race condition in the n_hdlc Linux kernel driver](https://a13xp0p0v.github.io/2017/03/24/CVE-2017-2636.html)
- [oss-security — CVE-2017-2636: local privilege escalation flaw in n_hdlc](https://www.openwall.com/lists/oss-security/2017/03/07/6)
- [NVD — CVE-2017-2636](https://nvd.nist.gov/vuln/detail/CVE-2017-2636)
- [cvedetails — CVE-2017-2636](https://www.cvedetails.com/cve/CVE-2017-2636/)
