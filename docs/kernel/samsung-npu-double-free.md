# Samsung NPU double free (CVE-2022-22265)

> A double free of the format buffer in Samsung's NPU vision-buffer driver (`/dev/vertex10`), reachable from an unprivileged app and exploited in the wild for local privilege escalation.

## Mechanism

!!! note
    Samsung's Neural Processing Unit exposes a vision device node, `/dev/vertex10`, backed
    by `drivers/vision/vision-core/vision-buffer.c`. A queue is described by a `vb_queue`
    struct that holds a `vb_format_list format`, whose `formats` array is heap-allocated.

    The invariant that breaks: after the `formats` buffer is freed on an error path, the
    pointer inside the global `vb_queue` is **not** cleared. A later teardown frees the same
    pointer again — a double free of a kernel heap object whose contents and timing the
    attacker controls.

The two frees come from two different ioctls operating on the same dangling pointer:

1. **First free** — `VS4L_VERTEXIOC_S_FORMAT` calls `vb_queue_s_format()`. When the
   format is invalid (`__vb_find_format()` fails to match the colorspace), the error path
   does `kfree(q->format.formats)` but leaves `q->format.formats` pointing at the freed
   block, which remains referenced by the persistent `vb_queue`.
2. **Second free** — `VS4L_VERTEXIOC_STREAM_OFF` runs `vb_queue_stop()`, which frees
   `q->format.formats` again.

## Walkthrough

```c
// 1) open the NPU vision node
int fd = open("/dev/vertex10", O_RDWR);

// 2) trigger the first free: submit an S_FORMAT with an invalid colorspace
//    so __vb_find_format() fails and the error path kfree()s q->format.formats
ioctl(fd, VS4L_VERTEXIOC_S_FORMAT, &bad_format_list /* invalid format */);
// q->format.formats is now dangling but still stored in the global vb_queue

// 3) reclaim the freed slot with a controlled object (see below)

// 4) trigger the second free via STREAM_OFF -> vb_queue_stop()
ioctl(fd, VS4L_VERTEXIOC_STREAM_OFF, &stream);
```

The double free is then turned into a page-table-controlled read/write. The public
analysis sprays the freed slot and pivots to PTE control:

```text
- reclaim the freed object (~128-byte kmalloc) with controlled data
  (e.g. signalfd objects), and spray with pipe buffers to win reuse
- gain control of a Page Table Entry via the reclaimed object
- read/write physical memory; locate the kernel base
- disable SELinux and inject into init (libbase.so) by walking
  current->mm->pgd, flushing the TLB to make PTE edits take effect
```

!!! warning
    Reachability changed over time. When in-the-wild samples were first seen (early 2021),
    an `untrusted_app` could open `/dev/vertex10` without SELinux blocking it; Samsung
    tightened the SELinux policy around mid-2021. The memory bug itself has existed since
    the NPU debuted in the Galaxy S10 (Exynos 9820).

## Detection

- Unexpected `untrusted_app` access to `/dev/vertex10`.
- An `S_FORMAT` ioctl that returns an error (invalid format) followed by `STREAM_OFF` on
  the same fd is the precise double-free pattern.

## Mitigation

- Samsung's fix sets the freed pointer to `NULL` after `kfree`, so the second free is a
  no-op (defusing the dangling reference in the global `vb_queue`).
- Patched in the Samsung Mobile Security (SMR) **January 2022** maintenance release;
  affects Android P(9.0) through S(12.0) on selected Exynos chipsets.
- Listed in CISA's Known Exploited Vulnerabilities catalog (exploited in the wild).

## References

- [CVE-2022-22265: Samsung NPU device driver double free in Android (Project Zero 0day-in-the-wild RCA)](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2022/CVE-2022-22265.html)
- [CVE-2022-22265 Samsung NPU driver analysis (javierprtd / soez.github.io)](https://soez.github.io/posts/CVE-2022-22265-Samsung-npu-driver/)
