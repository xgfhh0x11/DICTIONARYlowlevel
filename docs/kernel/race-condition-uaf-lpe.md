# race-condition UAF LPE (CVE-2020-27786)

> A race in the ALSA rawmidi ioctl buffer-resize path frees the runtime buffer while a concurrent read/write still uses it, yielding a use-after-free that escalates to local root.

## Mechanism

!!! note
    The invariant being violated is "a buffer must not be freed while another thread holds a live pointer to it." The ALSA rawmidi core lets user space resize `runtime->buffer` via ioctl (`SNDRV_RAWMIDI_IOCTL_PARAMS`). Meanwhile `snd_rawmidi_kernel_read1()` / `snd_rawmidi_kernel_write1()` must copy to/from user space, and to do so they **temporarily drop the runtime spinlock** around `copy_from_user`/`copy_to_user`. That unlocked interval is the race window: a second thread can resize the buffer, freeing the old `runtime->buffer`, while the first thread resumes and dereferences the now-freed pointer — a [use-after-free](../primitive/use-after-free.md) write/read.

The bug is a textbook [race-condition-uaf-lpe](race-condition-uaf-lpe.md) pattern: a lock is dropped to safely touch user memory, but the shared object it protects can be mutated and freed in that gap. Because the user controls both the copy timing (via page faults) and the resize, the window can be widened deterministically.

## Walkthrough

From the public write-up and the oss-security disclosure, the race is driven with two threads plus `userfaultfd` to stall the copy.

??? example "Conceptual race structure"
    ```c
    // Thread A: issue a write whose source page is backed by userfaultfd.
    // copy_from_user() blocks mid-copy with the runtime lock released,
    // while A still holds a pointer into runtime->buffer.
    write(midi_fd, uffd_backed_page, len);

    // Thread B: resize the runtime buffer, which frees the old buffer.
    struct snd_rawmidi_params p = { .buffer_size = new_size, ... };
    ioctl(midi_fd, SNDRV_RAWMIDI_IOCTL_PARAMS, &p);

    // Thread A resumes the copy -> writes into freed memory (UAF).
    ```

Logical steps:

1. Open a rawmidi device and start a read or write whose user buffer faults (userfaultfd) to suspend the kernel mid-copy with the lock dropped.
2. From another thread, resize the runtime buffer so the old allocation is `kvfree()`d.
3. Resume the stalled copy; the kernel now reads/writes freed slab memory.
4. Reclaim the freed object with an attacker-controlled allocation (heap grooming) to convert the UAF into a controlled write, then escalate. See [slab-grooming](slab-grooming.md) and [arbitrary-write-primitive](../primitive/arbitrary-write-primitive.md).

## Detection

- Audit `open()` of `/dev/snd/midi*` / rawmidi nodes by processes with no audio role, especially alongside `userfaultfd` usage.
- `userfaultfd` syscalls from untrusted processes are a strong exploitation signal for many kernel UAF races; log/alert on them where the workload does not need it.
- KASAN-enabled kernels emit "use-after-free in snd_rawmidi_kernel_write1/read1" splats — invaluable in test/CI fleets.
- Watch for multi-threaded processes hammering `SNDRV_RAWMIDI_IOCTL_PARAMS` interleaved with read/write on the same fd.

## Mitigation

!!! warning
    Patch to a kernel containing commit `c13f1463d84b86bedb664e509838bef37e6ea317`, which adds `snd_rawmidi_buffer_ref()` / `snd_rawmidi_buffer_unref()` reference counting; `resize_runtime_buffer()` then refuses to free (returns an error) while `runtime->buffer_ref` is nonzero, closing the window.

- Distribution kernels (SUSE, Debian, Ubuntu, etc.) shipped fixes in early 2021 — apply vendor updates.
- Hardening that blunts UAF exploitation generally: `vm.unprivileged_userfaultfd=0` (restrict userfaultfd to privileged users), [slab-freelist-hardening](../mitigation/slab-freelist-hardening.md), and freelist randomization raise exploitation cost.
- Where rawmidi is unneeded, restrict access to `/dev/snd/` device nodes.

## References

- [CVE-2020-27786 — Race Condition & Use-After-Free write-up (ii4gsp)](https://ii4gsp.github.io/cve-2020-27786/)
- [oss-security — ALSA use-after-free Write in snd_rawmidi_kernel_write1](https://www.openwall.com/lists/oss-security/2020/12/03/1)
- [CVE-2020-27786 — CVE Details](https://www.cvedetails.com/cve/CVE-2020-27786/)
