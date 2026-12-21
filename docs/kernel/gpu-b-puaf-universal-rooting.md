# GPU B-PUAF universal rooting (CVE-2024-46740)

> Conceptual catalogue of CVE-2024-46740, an Android `binder` out-of-bounds-write that collapses into a use-after-free used by public "B-PUAF" universal-root chains.

## Mechanism

!!! note "Root cause"
    In `drivers/android/binder.c` the raw-data copy between binder objects in
    `binder_transaction` lacks a bounds check. When raw data exceeds the data
    section size, the copy overwrites the adjacent *offsets* section. During
    transaction cleanup the corrupted offsets are walked and used to decrement
    arbitrary binder node refcounts — releasing nodes prematurely and leaving
    other holders with dangling pointers. The OOB write (CWE-787) is the
    trigger; the resulting use-after-free (CWE-416) is the exploitable state.

The security boundary crossed is the app sandbox → kernel: binder is reachable
from every untrusted Android app, so a refcount-confusion UAF here is a direct
local privilege escalation surface.

## Walkthrough

High-level, from the public advisory and "B-PUAF" descriptions:

1. **Corrupt offsets.** Submit a crafted `BINDER_WRITE_READ` transaction whose
   raw data overruns the data section into the offsets array.
2. **Premature free.** Cleanup decrements a node refcount early, freeing a
   kernel object while a dangling pointer remains.
3. **Reclaim.** Reallocate the freed slab slot with an attacker-influenced
   object, producing a type confusion.
4. **Build R/W → root.** Convert the confusion into a kernel read/write,
   overwrite credentials/`task` state, and defeat SELinux. (See
   `use-after-free`, `dirtycred-credential-swap`.)

## Detection

- Untrusted apps issuing malformed `BINDER_WRITE_READ` ioctls with inconsistent
  data vs. offsets sizes.
- Kernel logs: binder oopses, `KASAN: use-after-free` in binder paths,
  unexpected node-release messages, panics on affected builds.
- Anomalous credential transitions / SELinux enforcing→permissive flips from a
  sandboxed app UID; new root processes parented to an app UID.
- Fleet view: devices below the 2024-11-05 patch level.

## Mitigation

- Apply the **Android Security Bulletin — November 2024 (2024-11-05 SPL)** fix;
  upstream stable backports landed in 5.4.284+, 5.10.226+, 5.15.167+, 6.1.110+,
  6.6.51+, 6.10.10+, 6.11.
- Keep SELinux enforcing; restrict app install sources.
- Build-time KASAN / kernel hardening to surface the OOB on test devices.

## References

- [NVD — CVE-2024-46740](https://nvd.nist.gov/vuln/detail/CVE-2024-46740)
- [CVE-2024-46740: Android Linux Kernel Binder OOB Write (Vulert)](https://vulert.com/vuln-db/CVE-2024-46740)
