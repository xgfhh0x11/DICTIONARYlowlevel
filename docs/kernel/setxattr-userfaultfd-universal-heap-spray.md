# setxattr + userfaultfd universal heap spray

> Combine `setxattr()` (which kmalloc's a user-sized, user-controlled buffer) with `userfaultfd` to stall the in-kernel `copy_from_user()` mid-copy, holding the allocation alive in a controlled state for as long as the attacker wants.

## Mechanism

The xattr write path allocates a kernel buffer exactly the size of the user value: `kvalue = kmalloc(size, GFP_KERNEL | __GFP_NOWARN)`, then `copy_from_user(kvalue, value, size)`, then `kfree(kvalue)`. Both size and contents are fully attacker-controlled, with **no header bytes** stolen and no minimum size — so it can target even kmalloc-8/16/32. The problem for a plain spray is that the buffer is freed before `setxattr()` returns.

!!! note
    `userfaultfd` removes that limitation. Place the value buffer straddling a page boundary and register `userfaultfd` on the *second* page. `copy_from_user()` copies the first page, then page-faults on the second; the fault is delivered to a userspace handler thread that simply **sleeps**. `copy_from_user()` — and therefore the whole `setxattr()` — is frozen mid-copy, keeping the `kmalloc` allocation live and in a controlled state. The handler decides exactly when to resume (finishing the copy and triggering the `kfree`), giving full lifetime control over the object — ideal for winning UAF races and grooming heap layout.

## Walkthrough

```c
// 1. Two-page buffer; second page is userfaultfd-registered and not yet present.
char *buf = mmap(NULL, 2*PAGE, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
// register uffd on buf+PAGE ... (UFFDIO_REGISTER)
size_t size = PAGE + 0x10;                 // copy crosses into the faulting page

// 2. Trigger the stalled allocation from a thread:
setxattr("/tmp/f", "user.x", buf, size, 0);   // blocks inside copy_from_user

// 3. uffd handler thread sleeps -> allocation stays alive.
//    Meanwhile the main thread performs the UAF / overlay it needs.
// 4. UFFDIO_COPY/CONTINUE resumes the fault -> copy completes -> kfree.
```

Expected result: the kmalloc'd object persists, filled with controlled bytes up to the fault point, until the attacker releases the fault — turning a transient spray into a held allocation with attacker-chosen free timing.

!!! warning
    Unprivileged `userfaultfd` is restricted on hardened kernels (`vm.unprivileged_userfaultfd=0`); FUSE-backed mappings are the common substitute for the same `copy_from_user` stall.

## Mitigation

`vm.unprivileged_userfaultfd=0` (or `CONFIG_USERFAULTFD` gated to `CAP_SYS_PTRACE`) blocks the unprivileged stall; hardened-usercopy and slab freelist randomization/hardening reduce the reliability of the resulting overlay.

## References

- [Linux Kernel universal heap spray (Vitaly Nikolenko, duasynt)](https://duasynt.com/blog/linux-kernel-heap-spray)
- [Four Bytes of Power: Exploiting CVE-2021-26708 (Alexander Popov)](https://a13xp0p0v.github.io/2021/02/09/CVE-2021-26708.html)
