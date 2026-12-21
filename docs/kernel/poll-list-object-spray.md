# poll_list object spray (CoRJail)

> Abuse the variable-size `struct poll_list` allocated on the slow path of `poll()`/`ppoll()` as a sprayable elastic object — controlled size, controlled lifetime, and a `next` pointer whose corruption yields an arbitrary-free primitive (the CoRJail Docker escape).

## Mechanism

!!! note
    When a `poll()`/`ppoll()` call watches more file descriptors than fit in the kernel's
    on-stack fast path, `do_sys_poll()` falls back to heap allocation: it builds a singly
    linked list of `struct poll_list` chunks, each `kmalloc`'d with
    `struct_size(walk, entries, len)`. Two properties make this an exploitation primitive.
    (1) **Elastic size** — the attacker chooses the FD count, so the allocation can be steered
    into any cache from kmalloc-32 up to kmalloc-4k. (2) **Attacker-held lifetime** — the
    objects live for the whole duration of the blocking `poll()` (controlled by the timeout
    or by keeping a watched FD un-ready), so a spraying thread can pin a slab slot for as long
    as it wants. Critically, the chunks form a list traversed and `kfree()`'d at teardown:
    corrupting a chunk's `next` pointer makes the kernel free an attacker-chosen address — an
    **arbitrary free**.

```c
struct poll_list {
    struct poll_list *next;     /* off 0x00  <-- corrupt -> arbitrary kfree() */
    int len;                    /* off 0x08  number of pollfd entries          */
    struct pollfd entries[];    /* off 0x10  8 bytes each                      */
};
```

## Walkthrough

The slow path allocates and, on completion, walks the list freeing every node:

```c
/* do_sys_poll: slow-path allocation */
len = min(todo, POLLFD_PER_PAGE);            /* <= 510 pollfd per page-sized chunk */
walk = walk->next = kmalloc(struct_size(walk, entries, len), GFP_KERNEL);

/* teardown: free the whole chain */
walk = head->next;
while (walk) {
    struct poll_list *pos = walk;
    walk = walk->next;                       /* attacker-controlled if corrupted   */
    kfree(pos);
}
```

Spraying is just many threads each calling `poll()` with a chosen FD count:

```c
struct pollfd pfds[N];                        /* N tunes the kmalloc size class    */
for (int i = 0; i < N; i++) { pfds[i].fd = quiet_fd; pfds[i].events = POLLIN; }
/* each thread pins one poll_list chunk for `timeout` ms */
poll(pfds, N, timeout_ms);
```

In **CoRJail** (corCTF 2022), the bug is an off-by-null in a procfs module that `kmalloc`s a
page and writes a terminating `'\0'` one byte past the end when the input is exactly
`PAGE_SIZE`:

```c
len = count > PAGE_SIZE ? PAGE_SIZE - 1 : count;
syscalls = kmalloc(PAGE_SIZE, GFP_ATOMIC);    /* kmalloc-4k */
copy_from_user(syscalls, ubuf, len);
syscalls[len] = '\x00';                        /* NUL at [PAGE_SIZE] when len==4096 */
```

??? example "Off-by-null → arbitrary free → Docker escape chain"
    1. Groom kmalloc-4k so a sprayed `poll_list` chunk sits directly after the vulnerable
       buffer; the stray NUL clears the low byte of that chunk's `next` pointer.
    2. The mangled `next` is dereferenced at `poll()` teardown, `kfree()`-ing an
       attacker-controlled address — an arbitrary free.
    3. Free a chosen victim object, reclaim it with a controlled object to leak kernel/heap
       pointers (defeating KASLR), then pivot to a `pipe_buffer`/cred primitive.
    4. Escape the container by switching namespaces
       (`switch_task_namespaces` / new credentials) so the process leaves the seccomp+namespace
       jail. Only one team solved it; first blood reframed the bug as a cross-cache NUL
       overflow onto a `simple_xattr` `list.next` in kmalloc-192.

!!! warning
    `poll_list` is allocated `GFP_KERNEL` on a path that the unprivileged caller fully drives,
    so it co-locates freely with security-relevant objects across many cache sizes — but the
    same flexibility means a botched arbitrary-free desynchronizes the freelist and panics on
    the next allocation if the reclaim race is lost.

## Mitigation

Containment defenses (seccomp allow-listing of `poll`/`ppoll` does *not* help — they are
benign syscalls) are ineffective; the relevant hardening is the same as for other
[elastic-objects](elastic-objects.md): freelist randomization/hardening, cache isolation
(`kmalloc-cg`/usercopy separation), and fixing the originating heap overflow. The CoRJail
source bug class is a classic [slab-oob-write-via-mount-option-parsing](slab-oob-write-via-mount-option-parsing.md)-style
off-by-one (the CVE-2022-0185 era), so allocation-size validation closes it at the root.

## References

- [CoRJail: From Null Byte Overflow To Docker Escape Exploiting poll_list Objects In The Linux Kernel (syst3mfailure)](https://syst3mfailure.io/corjail/)
