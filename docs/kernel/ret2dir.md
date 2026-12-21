# ret2dir (Return-to-direct-mapped memory)

> Defeat SMEP/SMAP/PXN-style "no kernel→user" defenses by reaching attacker-controlled user pages through their *kernel* alias in the physmap (direct map).

## Mechanism

!!! note "Why it works"
    To make most of physical RAM trivially reachable, the Linux kernel keeps a
    **direct map** (a.k.a. *physmap*) — a large, contiguous kernel virtual region
    that linearly maps all physical memory (`page_offset_base` on x86-64). This
    means **every** user page also has a second, *kernel-side* virtual alias:
    the same physical frame is addressable both from userland and from the
    physmap.

    Classic `ret2usr` exploits hijack a kernel pointer to point at a user
    address; defenses like **SMEP** (no kernel exec of user pages), **SMAP** (no
    kernel data access to user pages), ARM **PXN**, and PaX **KERNEXEC/UDEREF**
    all key on the *user* address. **ret2dir** sidesteps them: instead of jumping
    to the user alias, jump to the **physmap alias** of the very same page. That
    alias is a *kernel* address, so from the CPU's view nothing crosses the
    user/kernel boundary — the defenses see a kernel→kernel access and stay
    silent. The invariant abused: *user-controlled content is also present at a
    kernel address.*

The remaining problem is **finding** the physmap alias of a page you control
(*physmap spraying*) and making it hold your payload.

## Walkthrough

!!! warning "Authorized testing only"
    Run against a VM/kernel you own. Layout (`page_offset_base`, KASLR) varies by
    version and config; offsets below are illustrative.

**1. Spray controllable content into the physmap.** Allocate lots of user memory
and fill it with the payload (ROP chain / fake structures), so many physical
frames — and therefore many physmap addresses — contain it.

```c
#define SPRAY_MB 512
for (int i = 0; i < SPRAY_MB; i++) {
    char *p = mmap(NULL, 1<<20, PROT_READ|PROT_WRITE,
                   MAP_PRIVATE|MAP_ANONYMOUS|MAP_POPULATE, -1, 0);
    fill_with_payload(p, 1<<20);   // ROP chain, fake cred struct, etc.
}
```

**2. Locate a physmap alias.** On x86-64 the physmap is the linear map at
`page_offset_base`; the alias of physical address `pa` is `page_offset_base + pa`.
Two practical routes:

```text
# (a) Leak the physical frame of a sprayed page, then compute the alias:
#     /proc/self/pagemap (if readable) gives PFN -> pa = pfn << 12
#     alias = page_offset_base + pa
# (b) "physmap spraying": spray enough that a *known* physmap address is
#     overwhelmingly likely to contain your payload, no per-page leak needed.
```

**3. Redirect the hijacked kernel pointer to the alias.** Drive the bug (e.g. a
corrupted function pointer or a write primitive) to use the *physmap* address
instead of the user address:

```c
// Instead of: hijack_ptr = (void*)user_payload;   // blocked by SMEP/SMAP
hijack_ptr = (void*)(page_offset_base + payload_pa); // kernel-side alias: allowed
trigger_bug();   // kernel "returns into" / dereferences the physmap copy
```

Because `page_offset_base + payload_pa` is a kernel address holding *your* bytes,
the kernel executes/derefs attacker data while SMEP/SMAP observe only
kernel-resident memory and raise no fault.

**Expected effect:** control transfer (or data deref) into attacker-controlled
content despite ret2usr hardening — typically used to pivot a ROP chain that
flips creds to root.

## Detection

- Unusual kernel control flow / data deref landing inside the direct map at
  pages that mirror recent large user allocations.
- Heavy `MAP_POPULATE` spraying plus `/proc/*/pagemap` reads is a behavioral hint.

## Mitigation

- **XPFO (eXclusive Page Frame Ownership):** unmap a frame from the physmap while
  it is owned by userspace, so the kernel alias is *not present* — removing the
  second address ret2dir depends on (at a TLB-flush cost).
- Restrict `/proc/self/pagemap` PFN exposure to privileged users (done upstream).
- Mark the direct map non-executable (helps against the code-exec variant).

## References

- V. P. Kemerlis, M. Polychronakis, A. D. Keromytis. *ret2dir: Rethinking Kernel
  Isolation.* USENIX Security 2014 —
  <https://www.usenix.org/conference/usenixsecurity14/technical-sessions/presentation/kemerlis>
- Paper PDF — <https://www.cs.columbia.edu/~vpk/papers/ret2dir.sec14.pdf>
