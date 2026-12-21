# Double-fetch / user-kernel TOCTOU

> The kernel reads the same userspace address twice — once to validate a size, once to use it — and a racing user thread changes the value in between, turning a passed check into an overflow.

## Mechanism

!!! note
    A **double-fetch** is a kernel-side time-of-check-to-time-of-use race. Kernel code
    reads a value (a length/size/count) from a userspace address via `get_user` /
    `copy_from_user`, validates it, then reads the *same* address a second time and uses
    that value — assuming it did not change. A racing user thread mutating the value
    between the two fetches violates the validated invariant. Bochspwn's definition: race
    conditions where kernel code reads user-mode memory multiple times, assuming values
    remain constant between accesses.

The classic escalation: fetch #1 reads `count`, passes a bounds check, and sizes a
`kmalloc`; fetch #2 re-reads a now-larger `count` and copies that many bytes -> **heap
overflow** with controlled data. The attacker places the struct in shared/`mmap`'d memory
and runs a second thread that flips the value between "small/valid" and "large/evil";
`userfaultfd` registered on the page makes the *second* fetch fault, deterministically
stalling the kernel so the value can be flipped before it resumes.

## Walkthrough

Vulnerable handler pattern:

```c
long vuln_ioctl(struct foo __user *arg) {
    u16 len;
    get_user(len, &arg->len);            /* FETCH #1: get size  */
    if (len > MAX) return -EINVAL;        /* validate fetch #1   */
    buf = kmalloc(len, GFP_KERNEL);       /* size from fetch #1  */

    get_user(len, &arg->len);             /* FETCH #2: re-read!  */
    copy_from_user(buf, arg->data, len);  /* uses fetch #2 size  */
    /* attacker enlarged len between fetches -> heap overflow */
}
```

A concrete real bug is **CVE-2016-6516** in `ioctl_file_dedupe_range()` (`fs/ioctl.c`),
reached via the `FIDEDUPERANGE` ioctl: the `dest_count` field is fetched twice, the first
fetch sizes the allocation and the second drives the copy, yielding an undersized
allocation and heap overflow. The published exploit's flipping thread:

```c
void *flipping_thread(void *addr) {
    struct file_dedupe_range *range = addr;
    while (!finish) {
        flipping_ready = 1;
        while (!trigger_ready) {}
        usleep(interval);
        range->dest_count = evil_value;   /* flip count between fetches */
        interval++;
    }
}
/* #define FIDEDUPERANGE _IOWR(0x94, 54, struct file_dedupe_range)
   ret = ioctl(fd1, FIDEDUPERANGE, range);  build: gcc exploit.c -lpthread */
```

`userfaultfd` can replace the timing-based `usleep`/flip loop to deterministically stall
the kernel on the second fetch.

## Detection

Static pattern matchers find these: Wang et al. used Coccinelle to flag double-fetch
*situations* in the Linux kernel; Bochspwn (Jurczyk/Coldwind) and Bochspwn Reloaded
instrument a full-system emulator to catch repeated user-memory reads; DECAF (Schwarz et
al.) uses Intel TSX to detect double fetches at runtime.

## Mitigation

Read the user value **once** into a kernel local, validate that local, and use only the
local — or `copy_from_user()` the whole struct once and operate on the kernel copy. This is
the DECAF/DropIt single-read principle and the shape of the CVE-2016-6516 upstream fix.

## References

- [DECAF: Automated Detection, Exploitation, and Elimination of Double-Fetch Bugs (Schwarz et al.)](https://gruss.cc/files/double_fetch.pdf)
- [Bochspwn Reloaded (Jurczyk, Black Hat USA 2017)](https://j00ru.vexillium.org/talks/blackhat-usa-bochspwn-reloaded-detecting-kernel-memory-disclosure/)
- [CVE-2016-6516 (Red Hat Bugzilla #1362457)](https://bugzilla.redhat.com/show_bug.cgi?id=1362457)
- [CVE-2016-6516 exploit (wpengfei)](https://github.com/wpengfei/CVE-2016-6516-exploit)
