# Universal heap spray

> `userfaultfd` + `setxattr` (or `msg_msg`) lets an attacker allocate a fully content-controlled object of *any* `kmalloc` size and freeze it mid-`copy_from_user` indefinitely — a universal primitive for filling freed slots and elastic objects.

## Mechanism

Most slab sprays are constrained: `msgsnd()` prepends a 48-byte `struct msg_msg` header, pipe buffers and `sk_buff` have fixed shapes, and many allocate-then-immediately-free, so you cannot keep the object alive at the moment you trigger a UAF. A "universal" spray must satisfy three conditions: (1) attacker-chosen size down to the smallest caches, (2) attacker-chosen *content* with no uncontrolled header, and (3) persistence while the bug is triggered.

!!! note
    `setxattr()` does `kvalue = kmalloc(size, ...); copy_from_user(kvalue, value, size); ... kfree(kvalue);`. That gives conditions (1) and (2) — *you* pick `size` and every byte. The missing piece is persistence, supplied by `userfaultfd`: register a userfaultfd handler on a userspace page and place the `setxattr` source buffer so it straddles the page boundary. The kernel copies the first bytes, then **page-faults on the registered page mid-`copy_from_user`**; the fault is delivered to a userspace thread that simply *sleeps*. The half-copied `kvalue` object stays allocated and content-controlled for as long as that thread sleeps — exactly when you trigger the UAF / overlap. Releasing the fault lets `setxattr` finish and free.

The same freeze trick generalizes to `msg_msg`: hanging the `copy_from_user` of a multi-segment message right before it follows the `msg->next` pointer lets a UAF over the first segment redirect `next` to an arbitrary address, yielding [arbitrary read/write via msg_msg](arbitrary-read-via-msg-msg.md).

## Walkthrough

1. Allocate two adjacent pages; register `userfaultfd` on the **second** page only:

```c
char *area = mmap(NULL, 2*PAGE, PROT_READ|PROT_WRITE,
                  MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
struct uffdio_register reg = {
    .range = { .start = (long)(area + PAGE), .len = PAGE },
    .mode  = UFFDIO_REGISTER_MODE_MISSING,
};
ioctl(uffd, UFFDIO_REGISTER, &reg);
```

2. Lay the spray payload so the controlled bytes (e.g. a fake function pointer at offset 0) sit on page 1 and the buffer crosses into the un-faulted page 2:

```c
char *payload = area + PAGE - TARGET_SIZE + N;   // straddle boundary
build_fake_object(payload);                      // first N bytes fully controlled
```

3. From a child thread, fire `setxattr` with that payload as the value of `size = TARGET_SIZE`:

```c
setxattr("/tmp/x", "user.spray", payload, TARGET_SIZE, 0);
// kernel: kmalloc(TARGET_SIZE); copy_from_user(...) -> FAULTS on page 2 -> hangs
```

4. The uffd handler thread receives the fault and **does not** copy/wake — it sleeps. The `kvalue` object now occupies the target slab slot with attacker content.

5. With the spray frozen, trigger the UAF/overlap in the *other* thread so the dangling pointer now overlaps `kvalue`. Use it (e.g. call through the fake function pointer at offset 0).

6. Resolve the fault (`UFFDIO_COPY`/`UFFDIO_WAKE`) to let `setxattr` complete and `kfree`, cleaning up.

??? example "Reported successes (Nikolenko)"
    ```
    16-byte DCCP UAF   -> fake func ptr at offset 0, frozen via setxattr+uffd
    56-byte IrDA bug   -> target pointers in first 16 bytes
    works across all kmalloc-N caches; size + content fully user-controlled
    ```

Fork a child to run the spray so the parent keeps executing while the spray thread is blocked on the fault.

## Detection

- Anomalous: a process registering `userfaultfd` and then issuing `setxattr` with a value buffer that straddles a uffd-registered page; long-blocked tasks inside `copy_from_user` under `setxattr`/`msgsnd`.
- KASAN catches the subsequent UAF write/read; slab redzone/`CONFIG_SLAB_FREELIST_HARDENED` raises difficulty.

## Mitigation

- `vm.unprivileged_userfaultfd = 0` (sysctl) restricts `userfaultfd` to privileged users — removes the freeze primitive for unprivileged attackers. Modern kernels also gate it behind `CONFIG_USERFAULTFD` + SECCOMP-friendly flags.
- FUSE can substitute for userfaultfd as the page-fault-hang oracle; restrict unprivileged FUSE likewise.
- Generic slab hardening: `CONFIG_SLAB_FREELIST_RANDOM`, `RANDOM_KMALLOC_CACHES`, dedicated `kmalloc` caches for sensitive objects, and `init_on_alloc=1`.

## References

- [Linux kernel universal heap spray — Vitaly Nikolenko (duasynt)](https://duasynt.com/blog/linux-kernel-heap-spray)
- [Linux Kernel universal heap spray — cpeg](https://cpeggg.github.io/2019/05/08/LinuxKernelHeapSpray.html)
- [corCTF 2021 Fire of Salvation: msg_msg arbitrary read/write — Will's Root](https://www.willsroot.io/2021/08/corctf-2021-fire-of-salvation-writeup.html)
