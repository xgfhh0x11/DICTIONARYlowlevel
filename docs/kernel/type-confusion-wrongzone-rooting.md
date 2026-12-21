# type confusion WrongZone rooting (CVE-2018-9568)

> A type-confusion / memory-corruption flaw in the Linux/Android kernel's `sk_clone_lock` socket-cloning path, used by the "WrongZone" universal Android root, where a misused socket field becomes a controllable kernel write.

## Mechanism

!!! note "Bug class: type confusion in socket cloning (sk_clone_lock)"
    When a connection is accepted, the kernel clones the listening socket with `sk_clone_lock` in `net/core/sock.c`, producing a child `struct sock` that copies many parent fields. The disclosed flaw (CVE-2018-9568, CWE-704 "Incorrect Type Conversion or Cast") is that a field in the cloned socket can end up holding a value of the **wrong type** — a pointer/object is interpreted as a different structure than it actually is.

    Concretely, the cloning path mishandles a member so that a quantity that should be an inline scalar (such as an accounting/reference counter) is later treated as, or aliases, a pointer-bearing object. Because Linux's SLAB/SLUB allocator reuses freed chunks for objects of the same size class, an attacker can arrange for the confused field to overlap **attacker-controlled data** from a different object type living in the same cache.

    The security boundary that breaks is **kernel type safety**: the kernel dereferences or operates on a field believing it to be one type while the bytes are controlled by the attacker. Driving the socket's normal lifecycle (e.g. operations that decrement/free or that follow the confused pointer) then turns the confusion into a controlled free or a controlled write at an attacker-chosen kernel address — the stepping stone to overwriting credentials and gaining root.

## Walkthrough

Conceptual reconstruction from the public WrongZone disclosure (Wang Yong, "From Zero to Root") and the QuestEscape writeup. No offsets, no spray sizes, no exploit code.

1. **Trigger the clone.** Exercise the socket accept/clone path so `sk_clone_lock` produces a child `sock` whose mishandled field carries an out-of-type value.
2. **Groom the slab.** Use object spraying — classically [`sk-buff-spray.md`](sk-buff-spray.md) and other same-size-class allocations — to place attacker-controlled bytes where the confused field will be reinterpreted. This is textbook heap grooming / feng shui of the kernel allocator (see [`slab-grooming.md`](slab-grooming.md) and [`kmalloc-cache-feng-shui.md`](kmalloc-cache-feng-shui.md)).
3. **Weaponize the confusion.** Advance the socket's lifecycle so the kernel follows the confused field as if it were the legitimate type. Depending on the field, this yields a use-after-free or a write-what-where style corruption under attacker influence.
4. **Escalate to root.** Redirect the resulting primitive to overwrite a process's credential structure (e.g. zeroing UID/GID in `cred`) or to hijack a kernel control pointer, producing a root shell. WrongZone was demonstrated as a *universal* Android rooting technique across many devices (and later affected the Oculus Quest).

!!! warning "Universal, no-interaction, local"
    The bug needs no user interaction and no extra execution privileges (CVSS 7.8, AV:L). Its appeal to attackers was breadth: one type-confusion primitive that generalized across a wide range of Android kernels, which is why it shipped in multiple rooting toolkits.

## Detection

- **Patch-level inventory.** The fix landed in the **Android Security Bulletin of December 2018**. Devices below that patch level on affected kernels are exposed; MDM/inventory reporting of stale security patch levels is the primary signal.
- **Anomalous socket-clone behavior.** Successful exploitation manipulates socket accept/clone in unusual ways; kernel auditing or eBPF tracing of abnormal `sock` lifecycle events, paired with heavy same-size-class allocation bursts, can flag grooming activity.
- **Credential-tamper signals.** Sudden UID transitions to 0 by a process that was never privileged, or SELinux denials/avc spikes followed by an unexpected root context, are strong post-exploitation indicators on Android.
- **Crash forensics.** Imperfect grooming produces kernel oops/panic traces in `sk_clone_lock`, slab corruption messages, or "BUG: unable to handle" entries referencing socket structures.

## Mitigation

- **Apply the December 2018 patch** (and keep Android security patch level current); this fixes the type confusion at the source.
- **Allocator hardening:** `CONFIG_SLAB_FREELIST_RANDOM`, `CONFIG_SLAB_FREELIST_HARDENED`, and freelist pointer obfuscation make same-cache grooming and confused-pointer overwrites less reliable.
- **Architectural defenses that raised the bar:** **PAN (Privileged Access Never)** blocks the kernel from dereferencing user pointers, and **KASLR** removes static target addresses — the patched WrongZone-affected builds added exactly these. Hardware-backed CFI (e.g. PAC/BTI on newer arm64) further constrains hijacked control pointers.
- **Credential protection:** read-only/hardened `cred` handling and SELinux in enforcing mode reduce the value of a credential overwrite even if the primitive is obtained.

## References

- [NVD — CVE-2018-9568](https://nvd.nist.gov/vuln/detail/CVE-2018-9568)
- [Android Security Bulletin — December 2018](https://source.android.com/docs/security/bulletin/2018-12-01)
- [QuestEscape/exploit — CVE-2018-9568 WrongZone](https://github.com/QuestEscape/exploit/tree/master/CVE-2018-9568_WrongZone)
- [xairy/linux-kernel-exploitation (reference index)](https://github.com/xairy/linux-kernel-exploitation/blob/master/README.md)
