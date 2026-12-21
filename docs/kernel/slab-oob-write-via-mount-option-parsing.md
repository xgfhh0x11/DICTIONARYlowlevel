# slab OOB write via mount option parsing (CVE-2022-0185)

> An integer-underflow length check in `legacy_parse_param()` lets oversized filesystem-context mount parameters overflow a `kmalloc` page buffer, giving a slab out-of-bounds write usable for container escape / LPE.

## Mechanism

The new mount API (`fsopen`/`fsconfig`) parses legacy filesystem options through `legacy_parse_param()` in `fs/fs_context.c`. Parameter strings accumulate into a `PAGE_SIZE` buffer (`kmalloc(PAGE_SIZE, GFP_KERNEL)`), bounded by a length check before each copy.

!!! note
    The check is written as `if (len > PAGE_SIZE - 2 - size)`. The variables are unsigned; once `size` grows past `PAGE_SIZE - 2`, the subtraction **underflows** to a huge value, so the comparison always passes and the copy proceeds past the end of the buffer. The result is a heap out-of-bounds write into the slab (the page-sized fs_context buffer, kmalloc-4k) with attacker-controlled bytes — an OOB write reachable from an unprivileged user namespace.

## Walkthrough

The trigger drives `fsconfig()` repeatedly to push `size` past the threshold:

```c
// Unprivileged setup: gain CAP_SYS_ADMIN inside a new userns.
unshare(CLONE_NEWNS | CLONE_NEWUSER);

int fs = fsopen("ext4", 0);
// Append many string parameters until the accumulated 'size' exceeds PAGE_SIZE-2,
// underflowing the bounds check, then write past the kmalloc(PAGE_SIZE) buffer:
for (;;) fsconfig(fs, FSCONFIG_SET_STRING, "\x00", long_value, 0);  // OOB write
```

Reported exploit chain:

1. Heap overflow via repeated `fsconfig()` string parameters.
2. Reclaim adjacent `kmalloc-4k` slots with `msg_msg`; use `MSG_COPY` OOB read to leak kernel/heap addresses (beat KASLR and slab randomization).
3. Build an arbitrary primitive via list corruption, overwrite a `pipe_buffer` ops pointer, ROP, and escape the container namespace to root.

Expected result: controlled OOB write in kmalloc-4k → infoleak → RIP/data-only escalation and container escape.

## Detection

Unusual `fsconfig()`/`fsopen()` activity from an unprivileged user namespace, slab-redzone/KASAN OOB reports in `legacy_parse_param`, and `msg_msg`+`MSG_COPY` spray patterns are observable signals.

## Mitigation

Apply the upstream fix (the bounds check was corrected to compare against the right variable); restrict unprivileged user namespaces (`kernel.unprivileged_userns_clone=0` / `user.max_user_namespaces=0`); KASAN/redzones catch the OOB in testing.

## References

- [CVE-2022-0185 — Winning a $31337 Bounty after Pwning Ubuntu (Will's Root)](https://www.willsroot.io/2022/01/cve-2022-0185.html)
