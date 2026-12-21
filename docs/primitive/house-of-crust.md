# House of Crust

> Leakless Safe-Linking bypass via tcache stashing and largebin attacks, using only relative overwrites to reach a shell.

## Mechanism

House of Crust is a more complex variant described inside c4ebt's "House of Rust" writeup,
targeting glibc 2.32 and its **Safe-Linking** mitigation (the `PROTECT_PTR`/`REVEAL_PTR`
XOR-mangling of singly-linked `fd` pointers). Like `house-of-rust`, it abuses **tcache
stashing** as Safe-Linking's weak point: stashing moves chunks from a smallbin into tcache
without the same pointer-mangling validation, bypassing Safe-Linking *without any address
leak* on full-PIE/no-leak binaries.

!!! note
    "House of Crust" is the author's own term for a variant within the House of Rust
    writeup. It escalates the Rust primitives into a House-of-Corrosion-like attack driven
    entirely by relative overwrites.

## Walkthrough

Both variants use a UAF plus heap feng shui to chain a Tcache Stashing Unlink+ (TSU+), a
Tcache Stashing Unlink, and two largebin attacks. The largebin attack corrupts a free
largebin chunk's `bk`/`bk_nextsize` to write a controlled heap/libc pointer to a target.

The distinguishing feature of the Crust variant: instead of an FSOP overwrite of the
`stdout` `_IO_FILE`, it relies completely on relative overwrites, so it does not require the
target binary to be non-fully-buffered, and reaches a shell via stderr FSOP. Cost: more
allocations and a 1/16 (4-bit) libc entropy bruteforce.

!!! warning
    Sizes, bin choices, and the stashing recipe are tied to glibc 2.32's tcache/smallbin
    layout; later sanity checks change applicability.

## Mitigation

Safe-Linking (glibc 2.32) was meant to stop exactly this class of singly-linked-list
poisoning; the technique demonstrates the stashing path as a gap (see `safe-linking-bypass`,
`tcache-stashing-unlink-attack`). Later glibc tcache/largebin sanity checks (alignment
checks on demangled pointers, largebin `bk_nextsize` hardening from 2.30+) reduce
applicability; an unaligned demangled chunk is rejected with
`malloc(): unaligned tcache chunk detected`.

## References

- [Bypassing GLIBC 2.32's Safe-Linking Without Leaks: The House of Rust — c4ebt](https://c4ebt.github.io/2021/01/22/House-of-Rust.html)
- [c4ebt/House-of-Rust (GitHub)](https://github.com/c4ebt/House-of-Rust)
