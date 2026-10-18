# Hashed kernel pointers (%p hashing)

> Since Linux 4.15 the `%p` printf specifier hashes kernel pointers with SipHash so raw kernel addresses are not leaked through logs, sysfs or procfs; `%px` must be used to print a real address.

## Mechanism

!!! note
    **Invariant:** any unadorned `%p` no longer emits a real kernel address.
    `lib/vsprintf.c` routes plain `%p` through `ptr_to_id()`, which feeds the
    pointer value through **SipHash** keyed by a randomly generated, per-boot
    key (`ptr_key`). The 32-bit result is printed instead of the pointer, so an
    attacker reading kernel output cannot recover the kernel memory layout
    (defeating an info-leak / KASLR-bypass primitive). Printing the *actual*
    address now requires an explicit, greppable specifier (`%px`).

The motivation, from the commit by Tobin C. Harding (suggested by Kees Cook),
was that there were roughly 14,000 sites printing addresses with unadorned
`%p`. Rather than audit each one, the default was changed so that `%p` is safe
and code that genuinely needs a raw address opts in with `%px`.

On 64-bit systems the upper 32 bits of the hash are zeroed. Before enough
randomness is available to seed the key, `%p` prints the placeholder
`(ptrval)` rather than a guessable value.

!!! warning
    `%px` is functionally equivalent to `%lx` and prints the raw address with no
    hashing. Use it only after confirming the value cannot expose sensitive
    kernel memory layout to unprivileged readers. `%pK` is a separate mechanism
    gated by the `kptr_restrict` sysctl and is intended only for
    userspace-readable files (procfs/sysfs), not kernel logs.

## Walkthrough

??? example "Observe hashing in dmesg"
    A plain `%p` print yields a stable-per-boot hash, not an address:

    ```text
    $ dmesg | grep -i 'some pointer'
    ... ptr = 000000005e1b8f3a
    ```

    The same value printed with `%px` would show the real kernel virtual
    address (e.g. `ffffffff81a0c2e0`).

Disable hashing for debugging by booting with the documented kernel parameter,
which makes every `%p` print the address unmodified:

```text
no_hash_pointers
```

After reboot with `no_hash_pointers`, `%p` output matches `%px` output. The
parameter is intended for debugging only and prints a warning that the kernel
is now leaking addresses.

## Detection

Compare a `%p` value across two boots: if hashing is active the printed value
changes each boot (new random `ptr_key`); a value that is a plausible
`ffffffff...` kernel address indicates `%px`, `no_hash_pointers`, or a
weak-hash debug build.

## Mitigation

`%p` hashing is a defense-in-depth measure against pointer leaks that feed ASLR
bypasses; it complements [`kptr_restrict`](kptr-restrict.md),
[`dmesg_restrict`](dmesg-restrict.md) and
[kallsyms address restriction](kallsyms-address-restriction.md). It does not
stop leaks via deliberate `%px` use or other side channels — see
info-leak / pointer-leak / ASLR bypass.

## References

- [printk: hash addresses printed with %p — torvalds/linux@ad67b74](https://github.com/torvalds/linux/commit/ad67b74d2469d9b82aaa572d76474c95bc484d57)
- [hash addresses printed with %p (LWN.net)](https://lwn.net/Articles/740249/)
- [printk-formats — The Linux Kernel documentation](https://docs.kernel.org/core-api/printk-formats.html)
