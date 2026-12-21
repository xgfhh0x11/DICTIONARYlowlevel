# Mali GPU kernel code execution (CVE-2023-26083)

> The Mali "timeline stream" tracing facility leaked raw kernel pointers to unprivileged apps and let an attacker place controlled bytes at a known kernel address — the KASLR-break + groom primitive that anchored a real in-the-wild Android spyware chain into full kernel code execution.

## Mechanism

!!! note "An info-leak that doubles as a write-to-a-known-address grooming oracle"
    Arm's Mali kbase driver exposes a performance-tracing facility called the
    **timeline stream** ("tlstream" / "tl"). As Project Zero documents, this
    facility "was available to unprivileged code, traces all GPU operations
    across the whole system (including GPU operations by other processes), and
    **uses kernel pointers as object identifiers** in the messages sent to
    userspace."

    Two invariants are violated at once:

    1. **No kernel address may reach unprivileged user space.** The trace
       messages serialize the *raw kernel virtual address* of objects (e.g. KCPU
       command queues, `dma_fence`) as their ID. Reading the stream yields kernel
       pointers, collapsing KASLR to `kernel_base = leaked_ptr - known_offset`.
    2. **A trace facility should observe, not place attacker-controlled data at
       predictable kernel addresses.** Per the analysis, the primitive let the
       attacker "place 16 bytes of controlled data at a known kernel address"
       while *simultaneously* leaking layout information.

    On its own this is CWE-200 information exposure — it grants no write power.
    Its danger is as the **anchor stage of a chain**: a deterministic KASLR
    break *plus* a way to deposit forged bytes at an address you can compute. In
    the real-world exploit, that capability was blended with a *separate*
    use-after-free so freed memory could be reliably refilled with forged kernel
    objects — turning "leak + groom" into kernel R/W and ultimately **kernel code
    execution and root**.

    !!! warning "Exploited in the wild — commercial spyware"
        Google's Threat Analysis Group (TAG) discovered this chain in **December
        2022** and linked it to a commercial spyware vendor; it targeted Samsung
        Android devices. Arm received the report on **2023-01-17**. CVE-2023-26083
        is in the CISA Known Exploited Vulnerabilities catalog. Affected Mali
        lines span Midgard, Bifrost, Avalon, and Valhall.

## Walkthrough

The leak is reached from an unprivileged process by acquiring the timeline
stream and reading kernel pointers out of trace messages; the chain then pairs
it with a second bug to reach code execution.

```c
/* 1. Open the Mali device and complete the normal kbase handshake. */
int fd = open("/dev/mali0", O_RDWR);
ioctl(fd, KBASE_IOCTL_VERSION_CHECK, &ver);
ioctl(fd, KBASE_IOCTL_SET_FLAGS, &flags);

/* 2. Acquire a timeline-stream fd (unprivileged on vulnerable drivers). */
struct kbase_ioctl_tlstream_acquire acq = { .flags = /* CSF tracepoints */ 0 };
int tl_fd = ioctl(fd, KBASE_IOCTL_TLSTREAM_ACQUIRE, &acq);

/* 3. Cause an event that logs a pointer (e.g. create a KCPU queue), then read
 *    the stream and parse the embedded raw kernel pointer = KASLR break. */
unsigned char buf[4096];
read(tl_fd, buf, sizeof(buf));
uint64_t leaked = *(uint64_t *)(buf + 12);   /* object-ID field = kptr */
uint64_t kernel_base = leaked - KNOWN_OFFSET;
```

??? example "Why this is more than a leak — chaining into code execution"
    Per Project Zero, the chain combined the Mali primitive with **CVE-2023-0266**
    (an ALSA race condition). "Blending these two capabilities allows attackers
    to forge highly detailed `struct snd_kcontrol` objects." Concretely:

    ```text
    Mali tlstream  ->  (a) leak kernel pointers      -> defeat KASLR
                       (b) place 16 controlled bytes  -> seed forged fields
                          at a known kernel address

    ALSA UAF       ->  free an snd_kcontrol, refill the slot with the bytes
                       groomed above -> attacker-controlled function pointer /
                       data pointer at a *known* location

    Result         ->  kernel read/write -> overwrite kernel code / creds,
                       disable SELinux -> root
    ```

    The Mali bug supplies the determinism (known addresses + controlled bytes)
    that makes the UAF reliable rather than a probabilistic spray.

Expected behavior on a **patched** device: acquiring the timeline stream
requires elevated privilege, so an unprivileged app cannot read the buffer and
the pointers are never exposed.

## Detection

- **Patch level.** Apply the Arm/Android update (Dec 2023 generation, or the
  vendor's corresponding fix) that **restricts tlstream acquisition to privileged
  callers**; follow Arm's CVE-2023-26083 guidance for affected driver versions.
- **Behavioral.** Unprivileged `open("/dev/mali0")` →
  `KBASE_IOCTL_TLSTREAM_ACQUIRE` → `read()` of the stream, especially followed by
  KCPU/fence operations whose only purpose is to emit pointer-bearing messages,
  is the core leak signal. Pairing with an unrelated UAF (e.g. ALSA) in the same
  process is the chain signature.

## Mitigation

- Apply the fix that **gates the timeline stream behind privilege** — the
  facility is no longer acquirable by unprivileged code.
- Treat *any* kernel-pointer-bearing interface as privileged-only; deny GPU
  debug/trace ioctls to app sandboxes where the platform allows.
- Because this is the *anchor* of a chain, also ensure the paired
  memory-corruption bug (the UAF used for the actual write) is patched — removing
  the leak alone weakens but does not fully break such chains.

## References

- [Google Project Zero — Analyzing a Modern In-the-Wild Android Exploit (CVE-2023-26083)](https://projectzero.google/2023/09/analyzing-modern-in-wild-android-exploit.html)
- [NVD — CVE-2023-26083](https://nvd.nist.gov/vuln/detail/CVE-2023-26083)
- [8kSec — CVE-2023-26083: Kernel Pointer Leakage in Mali GPUs (timeline stream message buffers)](https://8ksec.io/cve-2023-26083-kernel-pointer-leakage-in-mali-gpus-timeline-stream-message-buffers/)
