# Freelist barrier objects

> Pre-place hard-to-free controlled objects (commonly `struct user_key_payload`) so that after a freelist corruption the per-CPU freelist terminates on a known-good chunk instead of walking into invalid pointers and crashing.

## Mechanism

After a double-free or freelist corruption the per-CPU freelist may contain attacker-chosen or garbage next-pointers. If the allocator pops past the intended chunk it dereferences a bad pointer and panics. A "barrier" is a set of controlled, allocator-valid free chunks placed so that the corrupted freelist resolves onto them rather than into unmapped memory.

!!! note
    The barrier turns a *probabilistic* corruption into a *deterministic* one. By seeding the cache with objects whose freelist next-pointers are valid (because the allocator itself wrote them), the attacker guarantees the next allocation lands on a controlled chunk and never crosses into corrupted state. This is a reliability/anti-crash measure layered on top of the corruption primitive — it does not itself corrupt anything.

!!! warning
    A good barrier object must be sprayable in a single syscall, size-controllable, content-controllable, and *not* freed by unrelated kernel activity. `struct user_key_payload` (the `"user"` key type via `add_key`) fits because it persists until explicit `keyctl(KEYCTL_REVOKE, ...)`.

## Walkthrough

From Google's kernelCTF write-up for CVE-2023-3390 on the hardened (`lts/cos mitigation`) target, the barrier is built with keyring payloads (snippet adapted from the published `exploit.c`):

```c
#define KEY_SPRAY_CNT 10
/* init user_keys for freelist barrier */
for (int i = 0; i < KEY_SPRAY_CNT; i++) {
        keys[i] = add_key("user", name_buf, buf, 0x1f8,
                          KEY_SPEC_PROCESS_KEYRING);
        keyctl(KEYCTL_REVOKE, keys[i], 0, 0, 0);
}
```

Details from the published exploit:

1. `add_key("user", ...)` with a `0x1f8` (504-byte) payload allocates a `struct user_key_payload`; per the write-up the payload lands in **kmalloc-1k** (the transient preparse buffer is the smaller `kmalloc-512`).
2. The keys are kept available as a reservoir of allocator-valid chunks.
3. After the bug corrupts the per-CPU freelist, freeing/reusing the barrier chunks re-seeds the cache so the next allocation resolves onto a controlled chunk — "used as freelist barrier, which prevents kernel crashes after percpu freelist is corrupted."

??? example "Why this matters on hardened kernels"
    On kernels where a corrupted freelist would otherwise panic (mitigation configs), the barrier is the difference between a one-shot crash and a reliable, repeatable exploit. The technique is therefore commonly paired with cross-cache and UAF primitives rather than used alone.

## Mitigation

`CONFIG_SLAB_FREELIST_RANDOM` / `CONFIG_SLAB_FREELIST_HARDENED` complicate deterministic barrier placement; limiting unprivileged `add_key` quota (`/proc/sys/kernel/keys/maxkeys`, user keyring limits) reduces the sprayability that makes keyring payloads convenient barriers.

## References

- [CVE-2023-3390 lts/cos mitigation exploit write-up (google/security-research)](https://github.com/google/security-research/blob/master/pocs/linux/kernelctf/CVE-2023-3390_lts_cos_mitigation/docs/exploit.md)
- [CVE-2023-3390 exploit.c (google/security-research)](https://raw.githubusercontent.com/google/security-research/master/pocs/linux/kernelctf/CVE-2023-3390_lts_cos_mitigation/exploit/extra-refined/exploit.c)
