# NULL-page mapping (mmap NULL page)

> Mapping virtual address 0 so that a kernel (or program) NULL-pointer dereference reads attacker-controlled data and code instead of faulting.

## Mechanism

When a process maps a page at virtual address `0`, the "null" pointer is no longer
an unmapped address: a dereference of `*(0)` now hits memory the attacker filled in.
Because the Linux kernel's data and code segments are based at zero and the kernel
historically dereferenced userland pointers directly, a kernel NULL-pointer
dereference would touch *this same page-zero* in the faulting process's address
space. An attacker who placed a fake struct (with a function pointer aiming at a
userland payload) at address 0 could therefore turn a harmless-looking
`NULL`-deref bug into kernel code execution and privilege escalation.

!!! note
    The invariant the mitigation enforces is "address 0 must stay unmapped for
    unprivileged code." Linux 2.6.23 added the `vm.mmap_min_addr` sysctl. The
    kernel rejects low mappings with, in effect,
    `if ((addr < mmap_min_addr) && !capable(CAP_SYS_RAWIO)) return -EACCES;`
    so an unprivileged `mmap(0, ..., MAP_FIXED, ...)` fails with `EACCES`. The
    technique only works when this check can be bypassed (privileged context,
    a misconfigured `mmap_min_addr=0`, an SELinux/LSM gap, or the `MMAP_PAGE_ZERO`
    personality applied to a setuid helper). With SMEP/SMAP and a nonzero
    `mmap_min_addr`, plain NULL-deref bugs "are generally not considered a security
    issue in modern kernel versions."

## Walkthrough

The historical primitive: explicitly request the zero page with `MAP_FIXED`.

```c
#include <sys/mman.h>
#include <stdio.h>

int main(void) {
    void *p = mmap((void *)0, 0x1000,
                   PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    printf("mmap(0) => %p, errno on fail = EACCES\n", p);
    return 0;
}
```

On a modern, correctly configured kernel this fails because `mmap_min_addr`
defaults to a nonzero value (commonly 65536):

??? example "Expected output (mitigation active)"
    ```
    $ cat /proc/sys/vm/mmap_min_addr
    65536
    $ ./map0
    mmap(0) => 0xffffffffffffffff, errno on fail = EACCES
    ```

    With `mmap_min_addr` set to 0 (legacy/misconfigured) the same call returns
    `0x0`, and you can then write a fake object plus payload into page zero before
    triggering the kernel bug.

!!! warning
    Setting `vm.mmap_min_addr=0` (sometimes done to run old `dosemu`/Wine/qemu
    setups) re-opens this entire bug class. Several CVEs (e.g. CVE-2009-2695 and
    later LSM/personality gaps) came from the kernel *declining* to enforce
    `mmap_min_addr` in specific paths even when the sysctl was nonzero.

The bypass chain documented by cr0/grsecurity:

1. Set the `MMAP_PAGE_ZERO` personality bit, then `exec` a setuid binary that holds
   `CAP_SYS_RAWIO` — the capability bypasses the `mmap_min_addr` check.
2. Or abuse a privileged helper that drops privileges but lets you load a library
   (e.g. `pulseaudio -L`), regaining control after page zero is mapped.
3. `mremap`/`mprotect` to grow and re-permission the area, then trigger the deref.

## Detection

- Read `/proc/sys/vm/mmap_min_addr`; a value of `0` (or a very low value) is a
  red flag. Distros default to 4096–65536.
- Audit for code or unit files that write `vm.mmap_min_addr=0` via `sysctl`.
- LSMs (SELinux `mmap_zero` / AppArmor) gate which domains may map low memory;
  alert on grants of that permission.

## Mitigation

- Keep `vm.mmap_min_addr` at the distro default (do not lower it).
- Enable SMEP and SMAP so the kernel cannot fetch instructions from, or read, user
  pages even if page zero is mapped.
- Use an LSM (`mmap_min_addr` LSM hook / SELinux `memprotect`) so the policy, not
  just the sysctl, governs low mappings.
- For the bug itself, fix the NULL dereference; treat NULL-derefs as security bugs
  (per Project Zero) rather than mere crashes.

## References

- [cr0 blog: Bypassing Linux' NULL pointer dereference exploit prevention (mmap_min_addr)](https://blog.cr0.org/2009/06/bypassing-linux-null-pointer.html)
- [Project Zero: Exploiting null-dereferences in the Linux kernel](https://projectzero.google/2023/01/exploiting-null-dereferences-in-linux.html)
- [Red Hat: SELinux policy and the mmap_min_addr protection (CVE-2009-2695)](https://access.redhat.com/articles/17995)
