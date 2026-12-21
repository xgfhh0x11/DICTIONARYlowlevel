# fastbin dup into stack

> After a fastbin dup, overwrite fd to a forged stack chunk and malloc onto the stack.

## Mechanism

Start from a `fastbin-dup` so a chunk sits in the fastbin twice. On one of the
duplicated allocations, overwrite the chunk's `fd` with a (safe-link-mangled)
pointer to a **fake chunk near the stack**. The fake location must carry a valid
**size field** in its header slot so the allocator accepts it. The next allocation of
that size then returns a pointer into the stack — an arbitrary write where you
control the target.

!!! warning
    On glibc >= 2.32 the `fd` overwrite must be **safe-link mangled**:
    `mangled = (chunk_addr >> 12) ^ target`. This requires a heap-address leak to
    compute the key, otherwise the forged `fd` is rejected/garbage.

## Walkthrough

```c
unsigned long stack_var[4] __attribute__((aligned(0x10)));
stack_var[1] = 0x20;                 // forged chunk size header at stack_var+0x10

// ... after a fastbin dup, d points at a freed chunk's fd field:
*d = (addr >> 12) ^ ptr;             // safe-linking: mangle fd to target the stack

// drain the duplicated chunks, then:
void *p = calloc(1, 8);              // returns the stack address
assert((unsigned long)p == (unsigned long)stack_var + 0x10);
```

`stack_var[1] = 0x20` is the forged size so the chunk at `stack_var+0x10` looks valid;
the `fd` overwrite uses the glibc 2.32+ `PROTECT_PTR` transform `(P >> 12) ^ target`.
**Expected output:** the final `calloc` returns `stack_var + 0x10` and the assert
passes — malloc handed out a pointer onto the stack, e.g. for overwriting a saved
return address.

## Mitigation

Safe-linking (2.32+) forces a heap leak; the fastbin size sanity check requires a
plausible forged size at the target; stack canaries and shadow stacks limit what the
stack write achieves.

## References

- [fastbin_dup_into_stack.c (glibc_2.35)](https://raw.githubusercontent.com/shellphish/how2heap/master/glibc_2.35/fastbin_dup_into_stack.c)
- [CTF-Wiki: fastbin attack](https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/fastbin-attack/)
