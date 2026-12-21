# UDP UFO out-of-bounds LPE (CVE-2017-1000112)

> A `MSG_MORE` UDP send can switch from the UFO (UDP Fragmentation Offload) append path to the ordinary fragmentation path mid-message, producing negative copy lengths that drive an out-of-bounds write into a socket buffer.

## Mechanism

When userspace builds a datagram incrementally with `MSG_MORE`, `__ip_append_data()` decides between the UFO path (`ip_ufo_append_data()`, one big linear skb fixed up by hardware/segmentation later) and the ordinary path (allocate fragment skbs). The choice depends on device features and per-send flags, which can differ **between two `send()` calls on the same message**.

!!! note
    The invariant being violated is *"a single appended datagram is built entirely on one path."* If the first `send()` builds a UFO skb (whose length is allowed to exceed MTU) and a second `send()` is then handled on the *non-UFO* path, the code computes `copy = maxfraglen - skb->len` against an over-MTU skb, making `copy` **negative**. The negative value steers control into the new-fragment branch, where `fraggap = skb_prev->len - maxfraglen` can exceed the MTU, and then `copy = datalen - transhdrlen - fraggap` also goes negative. These negative lengths flow into `skb_copy_and_csum_bits()`, which copies far past the skb's allocated tail — a linear heap out-of-bounds write (see [out-of-bounds-write.md](../primitive/out-of-bounds-write.md)). An analogous flaw existed in the IPv6 path.

The bug was introduced in 2005 (`e89e9cf539a2`, "[IPv4/IPv6]: UFO Scatter-gather approach") and fixed in 2017 by `85f1bd9a7b5a` ("udp: consistently apply ufo or fragmentation"), merged for Linux 4.14, which makes the path decision consistent for the whole datagram.

## Walkthrough

High-level reconstruction from Andrey Konovalov's public oss-security disclosure and writeup; no weaponised code or offsets reproduced.

1. **Create the condition.** On a UFO-capable interface with MTU < 65535, begin a UDP datagram. Unprivileged user namespaces make this reachable: a user can set up the interface, and disable `NETIF_F_UFO` or set `SO_NO_CHECK` to force the path switch between sends.
2. **Trigger the switch.** Send the first chunk with `MSG_MORE` so a UFO skb is created, then send a second chunk after the path has flipped to non-UFO. The negative-length arithmetic above causes `skb_copy_and_csum_bits()` to overflow the skb. Grooming the slab so a useful object follows the skb is classic [sk-buff-spray.md](sk-buff-spray.md) / [heap-grooming-feng-shui.md](../primitive/heap-grooming-feng-shui.md).

    ```c
    // conceptual: same datagram, path differs between the two appends
    send(fd, buf1, len1, MSG_MORE);   // builds a UFO skb (len may exceed MTU)
    send(fd, buf2, len2, 0);          // handled non-UFO -> copy/fraggap go negative
    ```

3. **Hijack control.** The public PoC overwrites the `skb_shared_info.destructor_arg->callback` function pointer that lives just past the skb data, redirecting it to attacker shellcode when the skb is destructed.
4. **Defeat mitigations.** The exploit bypasses **SMEP** and **KASLR** but **not SMAP** — execution is redirected to a kernel-resident payload rather than a userland buffer. See [disable-smep-via-cr4-rop.md](../mitigation/disable-smep-via-cr4-rop.md) and [token-stealing-shellcode-smep-bypass.md](token-stealing-shellcode-smep-bypass.md) for the surrounding bypass strategies. With unprivileged user namespaces available, this yields root.

!!! warning
    Because the corruption rides the network TX path and the overwritten pointer is an skb destructor callback, the trigger and the control-flow hijack are separated in time — useful for the attacker, awkward for naive call-stack-based detection.

## Detection

- **Crash/oops telemetry.** Failed attempts produce `dmesg` skb-related oopses, slab corruption reports, or KASAN out-of-bounds-write traces in the UDP/UFO append functions (`__ip_append_data`, `skb_copy_and_csum_bits`).
- **User namespace + netns activity.** Unprivileged processes creating user/network namespaces and then crafting UDP sockets with unusual `MSG_MORE` + `SO_NO_CHECK`/feature-toggle patterns is an anomalous sequence worth flagging where userns is allowed.
- **Post-exploitation tells.** uid-0 transitions from unprivileged parents, unexpected kernel-context execution, and SELinux/AppArmor denials following socket activity.

## Mitigation

- **Patch.** Update to a kernel containing `85f1bd9a7b5a` (Linux ≥ 4.14 and distro stable backports from Ubuntu/Debian/Red Hat). UFO was subsequently removed from the kernel entirely, eliminating the path-switch class.
- **Restrict user namespaces.** Set `kernel.unprivileged_userns_clone=0` (Debian/Ubuntu) or `user.max_user_namespaces=0` to deny the unprivileged path that makes the interface/feature manipulation reachable.
- **Defense in depth.** SMAP (where supported) blocks the simpler userland-payload variants; CONFIG_HARDENED_USERCOPY and slab hardening raise the cost of turning the OOB write into reliable control-flow hijack.

## References

- [CVE-2017-1000112: Exploiting an out-of-bounds bug in the Linux kernel UFO packets — Andrey Konovalov](https://xairy.io/articles/cve-2017-1000112)
- [oss-security disclosure (Andrey Konovalov)](https://www.openwall.com/lists/oss-security/2017/08/13/1)
- [CVE-2017-1000112 — Ubuntu Security](https://ubuntu.com/security/CVE-2017-1000112)
