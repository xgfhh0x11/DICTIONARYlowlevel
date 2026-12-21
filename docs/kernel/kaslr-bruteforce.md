# KASLR bruteforce

> When the kernel base has low entropy (≈8–9 bits on x86-64) and a failed guess does not crash the system, repeatedly retrying an exploit against each candidate base — or surviving the resulting oops — defeats KASLR by exhaustion rather than by an information leak.

## Mechanism

!!! note
    Kernel ASLR randomizes the physical/virtual load address of the kernel image once at boot. On x86-64 the image is mapped in the top 1 GiB window `0xffffffff80000000`–`0xffffffffc0000000`, 2 MiB-aligned — so there are only **512 possible slots** (one per 2 MiB), i.e. ~9 bits of entropy (LWN's early patch quoted "eight bits at best, depending on the e820 map"). The security of KASLR rests on the attacker not knowing which of those few hundred slots is live. Brute force attacks that one assumption directly: with so small a search space, *trying every slot* is computationally trivial — the only thing standing in the way is the **cost of a wrong guess**.

A wrong guess dereferences an address that is not the intended kernel object. Whether that is survivable decides whether brute force works:

- **Crash-on-miss (default hardened):** "A brute force attempt to find the address of interest is likely to result in a kernel oops, which may also lead to a panic depending on the nature of the error and the value of the `panic_on_oops` sysctl." With `panic_on_oops=1` (or any miss that corrupts unrecoverable state) the machine reboots — KASLR re-randomizes — and brute force is "virtually not feasible due to the high rate of a kernel panic."
- **Survivable-miss (the exploitable case):** If a wrong guess only kills the *current task* (an oops that does **not** panic), the attacker simply `fork()`s/retries against the next candidate. With ≤512 slots, ~256 tries on average finds the base. This is common in CTF kernels (`panic_on_oops=0`) and in real bugs where the faulting path unwinds cleanly per-process.

So the invariant being attacked is low entropy + survivable failure. Remove either (more entropy, or fatal-on-miss) and brute force collapses.

## Walkthrough

Enumerate the 512 candidate bases and probe each until one does not fault.

```c
#include <stdint.h>
#define KBASE_MIN  0xffffffff80000000UL
#define KBASE_MAX  0xffffffffc0000000UL
#define KBASE_ALIGN 0x200000UL              /* 2 MiB */
#define SLOTS  ((KBASE_MAX - KBASE_MIN) / KBASE_ALIGN)   /* 512 */

/* try_base() runs the exploit assuming this kernel base.
   Returns 0 if the guess survived (likely correct), nonzero on miss. */
for (uint64_t i = 0; i < SLOTS; i++) {
    uint64_t base = KBASE_MIN + i * KBASE_ALIGN;
    pid_t pid = fork();
    if (pid == 0) {
        _exit(try_base(base));            /* child absorbs the oops/SIGKILL */
    }
    int st; waitpid(pid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        printf("[+] kernel base = %#lx\n", base);
        break;
    }
}
```

Forking per attempt is the key trick: a survivable oops kills only the child, the parent moves to the next slot. Confirm the search space on a target:

```sh
# Real base (root only) — used to validate a brute-forcer offline:
$ sudo grep ' _text' /proc/kallsyms
ffffffff9b000000 T _text          # observe it is 2 MiB-aligned within the window
```

??? example "Why ~512 tries, not millions"
    ```text
    window      = 0xffffffffc0000000 - 0xffffffff80000000 = 0x40000000 (1 GiB)
    alignment   = 0x200000 (2 MiB)
    slots       = 0x40000000 / 0x200000 = 512
    entropy     = log2(512) = 9 bits
    expected tries to hit  = 512 / 2 = 256
    ```
    Contrast with userspace ASLR (often 28+ bits) where the same approach is hopeless.

!!! warning
    Brute force is loud and fragile. If `panic_on_oops=1` (the production default on many distros and the Android/CrOS norm) a single miss reboots the box and **re-randomizes** — your search restarts from scratch with new entropy each boot, making success effectively impossible. It also leaves a trail of oops/dmesg entries. Prefer a real info leak when one exists; reserve brute force for low-entropy, oops-survivable targets (many CTF images, `panic_on_oops=0`). Note KASLR brute force and *side-channel* KASLR breaks (prefetch timing, EntryBleed) are different techniques — the latter read the base without guessing-and-faulting.

## Detection

- Repeated oops/`general protection fault`/`BUG:` entries in `dmesg` from the same UID in a tight loop is a strong signal.
- A process that `fork()`s hundreds of short-lived children each issuing the same syscall against incrementing addresses is anomalous to EDR / audit.
- Boot-time `panic_on_oops` and oops-rate monitoring (the LWN article notes "system monitoring might also pick up on repeated oops").

## Mitigation

- Set `panic_on_oops=1` (and `oops=panic`) so any miss is fatal — converts the cheap survivable-miss into a reboot that re-randomizes.
- `CONFIG_PANIC_ON_OOPS` / hardened configs; rate-limit or kill processes triggering repeated oopses.
- Increase entropy: FGKASLR / function-granular randomization and larger KASLR windows shrink the per-slot hit probability.
- The structural fix is to deny survivable retries — without an oops-survivable miss, low entropy alone is not enough to brute force.

## References

- [Randomizing the kernel (LWN.net)](https://lwn.net/Articles/546686/)
- [Linux kernel oops (Wikipedia — panic_on_oops behavior)](https://en.wikipedia.org/wiki/Linux_kernel_oops)
