# ARM Memory Tagging Extension

> Armv8.5 lock-and-key memory safety: every 16-byte granule carries a 4-bit tag, the pointer carries a matching tag in its top byte, and a mismatch on load/store faults — catching UAF and overflow probabilistically.

## Mechanism

!!! note "Why it works"
    A use-after-free or linear overflow is just a pointer reaching memory it
    shouldn't. MTE attaches a small **secret** to both the pointer and the memory
    and checks they agree on every access.

    - Each aligned **16-byte granule** of memory has a 4-bit **Allocation Tag**
      (lock), stored out-of-band.
    - Each pointer carries a 4-bit **logical tag** in its **top byte** (bits
      59–56), usable because of **Top Byte Ignore (TBI)** — the tag is stripped
      before translation.
    - On most loads/stores the hardware compares pointer tag vs. allocation tag
      and "generate[s] an exception if Address Tag != Allocation Tag" (LLVM).

    The allocator re-tags memory on `malloc`/`free` (e.g. Scudo): a freed chunk's
    granule gets a new tag, so a dangling pointer (still holding the *old* tag)
    mismatches → UAF caught. Adjacent allocations get different tags, so a linear
    overflow crosses into a differently-tagged granule → overflow caught. With 4
    bits there are 16 tags, so detection is **probabilistic (~1 in 16 chance of a
    colliding tag)**, but cheap enough to run always-on.

    Instructions include `IRG` (insert random tag into a pointer) and `STG` (set a
    granule's allocation tag). The invariant: *a pointer may only access memory
    bearing the same tag it was minted with.*

## Walkthrough

**1. Select a tag-check mode per thread (Linux prctl).**

```c
#include <sys/prctl.h>
prctl(PR_SET_TAGGED_ADDR_CTRL,
      PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC,   // synchronous checking
      0, 0, 0);
```

Modes:

- `PR_MTE_TCF_SYNC` — synchronous: faulting access is **suppressed** and a
  `SIGSEGV` with `si_code = SEGV_MTESERR` is delivered at the instruction.
- `PR_MTE_TCF_ASYNC` — deferred: `SIGSEGV` with `si_code = SEGV_MTEAERR` and
  `si_addr = 0`, cheaper but imprecise.

**2. A tagged UAF faults.** With a tagging allocator, after free the granule is
re-tagged; using the stale pointer trips the check:

```text
# synchronous mode, dangling access:
SIGSEGV (SEGV_MTESERR) at the faulting load — corruption stopped at use, located.
```

**3. Override checking when needed.** `PSTATE.TCO` (Tag Check Override) disables
checking while set (`MSR TCO, #1`); the kernel forces it to 0 in signal handlers.

!!! warning "Probabilistic, and tags can be brute-forced"
    Only 4 bits → ~6% collision per try, and an attacker with a repeatable
    primitive can brute-force the tag. Stack tagging
    (LLVM `AArch64StackTagging`) and async mode trade coverage/precision for
    speed.

## Detection

In sync mode MTE *is* the detector: a precise SIGSEGV at the offending access.
Async mode batches violations and reports them at the next kernel entry, so the
report points at the syscall boundary rather than the exact instruction.

## References

- Linux kernel. *Memory Tagging Extension (MTE) in AArch64 Linux.* —
  <https://docs.kernel.org/arch/arm64/memory-tagging-extension.html>
- LLVM. *MemTagSanitizer.* — <https://llvm.org/docs/MemTagSanitizer.html>
- LWN. *The Arm64 memory tagging extension in Linux.* —
  <https://lwn.net/Articles/834289/>
