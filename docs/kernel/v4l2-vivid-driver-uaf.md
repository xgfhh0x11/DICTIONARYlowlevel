# V4L2 vivid driver UAF (CVE-2019-18683)

> Race conditions during stream-stop in the V4L2 `vivid` test driver free a `vb2_buffer` that is still queued, yielding a `kmalloc-1k` use-after-free exploitable for local privilege escalation via `/dev/video0`.

## Mechanism

!!! note "Why it works"
    The `vivid` driver (`drivers/media/platform/vivid`) is a software V4L2 capture
    device shipped as a loadable module by Ubuntu, Debian, Arch, SUSE and others;
    where loaded, `/dev/video0` is reachable by logged-in users via ACLs. Its
    stream-stop paths — `vivid_stop_generating_vid_cap()`,
    `vivid_stop_generating_vid_out()` and `sdr_cap_stop_streaming()` — **drop
    `vivid_dev.mutex` while calling `kthread_stop()`**.

    That unlock opens a window: a concurrent `vb2_fop_read()` (a plain `read()` on
    the device) can manipulate the buffer queue during stop. An attacker who wins
    the race adds an extra `vb2_buffer` to `vb2_queue.queued_list` *after* the stop
    path believes the queue is settled. When `__vb2_queue_free()` then frees
    buffers, or streaming restarts, the driver dereferences a `vb2_buffer` that has
    already been freed — a **use-after-free** in the `kmalloc-1k` cache, first
    caught by KASAN in `vid_cap_buf_queue()` during linked-list manipulation. The
    invariant abused: *the buffer queue is assumed stable across stream-stop, but
    the mutex is released mid-operation.*

Because the freed object is a `vb2_buffer` whose `->vb2_queue->mem_ops->vaddr()`
is called later, reclaiming the slot with a controlled object gives a function
pointer hijack.

## Walkthrough

!!! warning "Authorized testing only"
    Reproduce only on a VM you own running an affected kernel (≤ 5.3.8) with the
    `vivid` module loaded.

**1. Race the stream-stop.** Two pthreads pinned to different CPUs loop on
open/read/close of the device, racing `vivid_stop_generating_vid_cap()` against
the capture kthread `vivid_thread_vid_cap()`:

```c
// thread A and thread B, each pinned to its own CPU
for (;;) {
    int fd = open("/dev/video0", O_RDWR);
    char buf[64];
    read(fd, buf, 0xfffded);   // drives vb2_fop_read into the stop window
    close(fd);
}
```

**2. Reclaim the freed `vb2_buffer` (userfaultfd + setxattr spray).** Using
"xairy's" technique, ~44 sprayer threads call `setxattr()` whose user buffer is
backed by a `userfaultfd` page, so the controlled `vivid_buffer`-shaped object is
frozen inside `kmalloc-1k` exactly when the UAF slot is reclaimable:

```c
// each sprayer: setxattr with a uffd-backed value of size ~1k
setxattr("/tmp/a", "user.x", uffd_page /*1024 bytes*/, 1024, 0);
// uffd handler holds the copy_from_user open to control reclaim timing
```

See [userfaultfd race-window widening](userfaultfd-race-window-widening.md) and
[setxattr spray](setxattr-spray.md) for the underlying primitives.

**3. Leak KASLR.** The exploit parses kernel warnings from `/dev/kmsg`, reading
leaked `RSP`/`R11` register values to recover the kernel stack location and the
KASLR displacement:

```sh
# attacker reads kernel log to harvest leaked register state
cat /dev/kmsg | grep -i 'RSP\|R11'
```

**4. Plant a fake `vb2_queue`/`vb2_mem_ops` and hijack control flow.**
`adjtimex()` (again via `userfaultfd`) freezes a crafted `timex`-shaped structure
on the kernel stack containing a fake `vb2_queue` whose `mem_ops->vaddr` points at
a stack-pivot gadget (`push rdi ; pop rsp`). When the freed `vb2_buffer` is used,
`vb2_buffer->vb2_queue->mem_ops->vaddr()` pivots to a kernel-stack ROP chain.

**5. Escalate.** The ROP chain calls `run_cmd()` to execute a script that rewrites
`/etc/passwd` (clearing the root password), then `do_task_dead()` to exit cleanly.

**Expected effect:** KASAN-flagged UAF write in `v4l2_device_release` /
`vid_cap_buf_queue()` on a vulnerable kernel; on the weaponized path, a root
shell.

## Detection

- KASAN: `use-after-free` in `vid_cap_buf_queue()` / `v4l2_device_release` in the
  `kmalloc-1k` cache is the canonical signature.
- Behavioral: rapid open/read/close churn on `/dev/video0` from multiple CPUs,
  combined with `setxattr`/`adjtimex` spray and `/dev/kmsg` scraping.

## Mitigation

- **Patch:** fix the mutex locking in the vivid stop paths (upstream fix landed in
  the V4L2 vivid driver; update to a kernel ≥ the fix, post-5.3.8).
- **Unload/blacklist `vivid`** — it is a test driver with no production need;
  blacklisting the module removes the attack surface entirely.
- Restrict unprivileged `userfaultfd` (`vm.unprivileged_userfaultfd=0`) and tighten
  `/dev/kmsg` (`dmesg_restrict=1`) to break the reclaim and KASLR-leak steps.

## References

- Alexander Popov — *CVE-2019-18683: Exploiting a Linux kernel vulnerability in
  the V4L2 subsystem* —
  <https://a13xp0p0v.github.io/2020/02/15/CVE-2019-18683.html>
- NVD — CVE-2019-18683 — <https://nvd.nist.gov/vuln/detail/CVE-2019-18683>
- PT-2019-05 advisory (Positive Technologies) —
  <https://www.ptsecurity.com/ww-en/analytics/threatscape/pt-2019-05/>
