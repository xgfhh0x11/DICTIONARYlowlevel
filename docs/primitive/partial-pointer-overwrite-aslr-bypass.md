# Partial Pointer Overwrite ASLR Bypass

> Overwriting only the low byte(s) of a stored pointer or return address to redirect it within a known range — no information leak required, because ASLR never randomizes the page offset.

## Mechanism

Address Space Layout Randomization (and PIE for the main binary) relocates whole
memory regions — stack, heap, libraries, code — by a random *base* on each run.
Crucially, that base is applied at **page granularity**: pages are 4096 bytes, so
the randomization is a multiple of `0x1000`. Anything finer than a page is never
touched.

!!! note
    Because the relocation is page-aligned, the **low 12 bits of every address —
    the page offset — are fixed and identical across runs**. On x86-64 that means
    the lowest three hex nibbles of any pointer are constant and *known*, even
    with ASLR/PIE fully enabled. A partial overwrite exploits exactly this: if you
    can write the *last byte* (or two) of a stored pointer, you change only the
    low, non-randomized portion. The high bytes — the part ASLR actually
    randomized — are left untouched, so the pointer stays inside the correct
    region and you need no leak to know them. The reachable targets are limited to
    the span the controllable bytes can express: one byte gives you the bottom
    0x100 / the low nibble freedom within the same `0x1000`-`0x10000` window; two
    bytes widen the range but partially fight the lowest randomized nibble, making
    it a 1-in-16 brute force.

As guyinatuxedo's Nightmare notes for PIE: *"you can overwrite the last byte of
the instruction address which will let you jump within a certain range around the
original address, without having to use an infoleak or brute force the address."*
The same logic applies to a saved return address, a GOT entry, a heap chunk
pointer, or a vtable pointer.

## Walkthrough

The classic setup: a stored return address (or function pointer) already points
into the target region; you want it to point at a nearby gadget/function in that
same region. You only need to overwrite enough low bytes to cover the difference.

```text
saved return address (in libc, ASLR on):   0x7f3a_c1b4_2e_47
                                            \_______/ \___/ \/
                                           randomized  ???  fixed low byte(s)

target you want (same library):             0x7f3a_c1b4_2e_a3
                                            differs only in the low byte 47 -> a3
```

If the original and target differ only in the last byte, a single-byte overwrite
suffices and is **deterministic** — no brute force. If they differ in the second
byte too (whose top nibble is randomized), you overwrite two bytes and brute
force the one randomized nibble (16 tries on average).

A typical off-by-one / single-null overwrite delivers exactly one byte:

```c
char name[8];
read(0, name, 9);          /* one byte past -> overwrites low byte of an
                              adjacent saved pointer */
```

With format strings the same is done precisely: `%<n>c%<k>$hhn` writes a single
byte (`hhn`) to the `k`-th argument slot, letting you set the low byte of a
pointer to a chosen value.

??? example "Why no leak is needed (concrete arithmetic)"
    ```text
    Page size            = 0x1000  -> low 12 bits never randomized
    Function A in libc   = base + 0x4e147
    Function B in libc   = base + 0x4e1a3
    Difference           = 0xa3 - 0x47 = 0x5c   (fits in one byte)

    => overwrite ONLY the last byte 0x47 -> 0xa3.
       'base' (the ASLR-randomized part) cancels out: we never needed it.
    ```
    Because both functions share the same `base`, redirecting between them is
    pure low-byte arithmetic that ASLR cannot perturb.

!!! warning
    The technique only works when the original pointer already lands in the right
    region and your desired target is *close enough* that the bytes you control
    cover the delta. Reach beyond the low byte and you collide with the lowest
    *randomized* nibble (bits 12-15), turning a deterministic write into a
    brute-force with ~1/16 success per attempt — viable only if the process
    respawns (forking server) without re-randomizing, or you can retry cheaply.
    Endianness matters: on little-endian x86, the byte you write first *is* the
    low byte of the pointer.

## Detection

A function pointer or return address that points slightly off its expected target
within the same region is the signature. Stack canaries do not stop a partial
overwrite that avoids the canary; CFI / shadow stacks (CET) detect the redirected
return. Crash telemetry showing control transfer to an unexpected-but-nearby
address in the right module suggests a partial overwrite.

## Mitigation

Full RELRO + PIE does not prevent partial overwrites of non-protected pointers,
but CET shadow stacks and forward-edge CFI catch the redirected control flow.
Re-randomizing on each fork (avoiding `fork`-without-`exec` servers) denies the
free brute-force retries that two-byte overwrites rely on. Ultimately, prevent the
precursor [out-of-bounds-write](out-of-bounds-write.md) /
[off-by-one-error](off-by-one-error.md) / [format-string-write](format-string-write.md)
that lets an attacker reach the pointer's low byte at all.

## References

- [guyinatuxedo/nightmare — ASLR/PIE & partial overwrite (insomnihack18_onewrite)](https://github.com/guyinatuxedo/nightmare/blob/master/modules/17-stack_pivot/insomnihack18_onewrite/readme.md)
- [guyinatuxedo/nightmare — ASLR/PIE mitigation overview](https://guyinatuxedo.github.io/5.1-mitigation_aslr_pie/index.html)
