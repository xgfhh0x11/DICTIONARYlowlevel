# DirtyCred route4_change double free (CVE-2022-2588)

> A condition mismatch in `route4_change()` leaves a freed `cls_route` filter on its hash list, yielding a double free that DirtyCred turns into root by swapping credentials after the permission check.

## Mechanism

CVE-2022-2588 is a double free in `route4_change()` in `net/sched/cls_route.c`, the "route" classifier of the traffic-control (`tc`) subsystem. The bug was introduced in Linux v3.17 (2014) and is reachable by an unprivileged user inside a **user namespace** (which grants `CAP_NET_ADMIN` over a private net namespace, exposing `tc` filter configuration).

!!! note
    The root cause is a mismatch between the *unlink* condition and the *free* condition for the old filter `fold` during a filter replacement. The code unlinks the old filter only when:

    ```c
    if (fold && fold->handle && f->handle != fold->handle)
        /* unlink fold from the hash bucket list */
    ```

    but it frees `fold` under the broader:

    ```c
    if (fold)
        /* call_rcu(&fold->rcu, route4_delete_filter); */
    ```

    If a user creates a filter whose `handle` is `0`, then triggers a replacement, the `fold->handle` check fails so the filter is **not unlinked** -- yet it is still freed. A dangling pointer to the freed `route4_filter` remains on the linked list, and a second operation frees it again: a **double free**. With `CONFIG_NET_CLS_ACT` enabled, the embedded `route4_filter->exts.action` object is also double-freed.

The two double-free primitives land in different slab caches: the `route4_filter` object is in **kmalloc-192**, and the `route4_filter->exts.action` object is in **kmalloc-256**.

## Walkthrough

DirtyCred is a generic technique: rather than corrupting code pointers, it uses a free/double-free primitive to **swap a low-privileged credential object for a high-privileged one that is allocated from the same cache after a permission check has already passed**. Here the double free is the swap primitive.

Two attack variants are demonstrated:

```
Task-credential variant (kmalloc-192):
  1. Trigger the route4 double free on the route4_filter object.
  2. Free a victim cred struct so it lands on the same kmalloc-192 freelist.
  3. Reallocate the dangling slot with a privileged cred (uid 0),
     so the running task now references a root credential.

File-credential variant (kmalloc-256):
  1. Trigger the double free on route4_filter->exts.action.
  2. Open the read-only target file -> a struct file passes the
     write-permission check while pointing at a writable mode.
  3. Use the double free to swap the file's credential after the
     check, so a write() lands in a file you only had read on.
```

The classic setup to reach the vulnerable path:

```c
unshare(CLONE_NEWUSER | CLONE_NEWNET);   // get CAP_NET_ADMIN in netns
// add a route4 filter with handle 0, then replace it to trigger
// the unlink/free condition mismatch -> double free
```

??? example "Expected result"
    The public exploit (Markakd/CVE-2022-2588) writes to `/etc/passwd` via the file-credential swap and escalates to root, and was demonstrated against Ubuntu 20, CentOS 8, and Debian 11 kernels. Outcome: an unprivileged user in a user namespace obtains a root shell or arbitrary writes to read-only files.

## Detection

- Unprivileged creation of `tc` route4 filters with `handle 0` followed by replacement is a strong signature; audit `unshare(CLONE_NEWUSER)` paired with netlink `tc` filter add/replace.
- Slab freelist consistency checks (`CONFIG_SLAB_FREELIST_HARDENED`) and double-free detection in `kfree` flag the second free.

## Mitigation

- Patch the condition mismatch in `route4_change()` so the unlink and free conditions agree (the upstream fix removes the divergence).
- Restrict unprivileged user namespaces (`kernel.unprivileged_userns_clone=0` / `user.max_user_namespaces=0`) to remove reachability.
- DirtyCred-class mitigation: isolate privileged credential objects into dedicated caches (e.g. via `kmem_cache` separation / vmalloc-backed cred allocation) so a freed non-privileged object cannot be reallocated as a privileged one.

## References

- [Markakd/CVE-2022-2588 exploit and writeup](https://github.com/Markakd/CVE-2022-2588)
- [What is DirtyCred and how can it be mitigated? (CrowdStrike)](https://www.crowdstrike.com/en-us/blog/what-is-the-dirtycred-exploit-technique/)
