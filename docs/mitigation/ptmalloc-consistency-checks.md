# ptmalloc consistency checks

> glibc's malloc (ptmalloc) sprinkles integrity assertions through `malloc.c` — unlink FD/BK validation, `size` vs. `prev_size` agreement, double-linked-list checks, tcache key double-free detection and fastbin/top sanity — that call `malloc_printerr` and `abort()` when heap metadata is corrupted.

## Mechanism

!!! note "Why it works"
    ptmalloc stores allocator metadata (chunk sizes, free-list pointers) **inline,
    adjacent to user data**. A linear overflow or a use-after-free therefore lets
    an attacker forge that metadata to coerce `malloc`/`free` into returning an
    attacker-chosen pointer. The consistency checks defend a simple invariant:
    *metadata that the allocator is about to trust must still be self-consistent
    with the redundant copies the allocator itself maintains.*

    Each free list carries redundancy the attacker must keep coherent:

    - A doubly-linked bin keeps both `fd` and `bk`. Unlinking a chunk `P` between
      `FD` and `BK` is only valid if `FD->bk == P` **and** `BK->fd == P`.
    - Each chunk stores its `size`; the *next* chunk stores `prev_size`. For a
      free chunk these must agree, so the boundary tags cross-check.
    - tcache entries (glibc ≥ 2.26) carry a per-thread random **`key`**; on free
      it is stamped into the chunk, and a second free of the same chunk is caught
      because the key is already present — defeating naive tcache double-free.

    None of these are bullet-proof (an attacker who controls enough adjacent
    bytes can satisfy them), but they convert *silent* exploitation into a loud
    `malloc_printerr` abort, raising the bar for one-shot corruptions.

## Walkthrough

The check that fires depends on which structure you corrupt. The exact strings
and conditions below are from glibc `malloc/malloc.c`.

**1. The unlink checks (`unlink_chunk`).** Before splicing a chunk out of a bin,
glibc validates the boundary tag and both list links:

```c
/* glibc malloc/malloc.c, unlink_chunk() */
if (chunksize (p) != prev_size (next_chunk (p)))
    malloc_printerr ("corrupted size vs. prev_size");

if (__glibc_unlikely (fd->bk != p || bk->fd != p))
    malloc_printerr ("corrupted double-linked list");
```

For largebin chunks the nextsize ring is checked too:

```c
if (p->fd_nextsize->bk_nextsize != p || p->bk_nextsize->fd_nextsize != p)
    malloc_printerr ("corrupted double-linked list (not small)");
```

So the classic unsafe-unlink write requires
forging `fd`/`bk` such that `fd->bk` and `bk->fd` both point back at `P` — the
reason modern unlink attacks aim those pointers at a location holding a pointer
to the chunk itself.

**2. tcache double-free key.** Freeing into the tcache stamps a `key`; a repeat
free is caught:

```c
/* tcache double-free guard in _int_free */
if (__glibc_unlikely (e->key == tcache))
    /* walk the bin to confirm, then: */
    malloc_printerr ("free(): double free detected in tcache 2");
```

This is exactly the [glibc-tcache-double-free-key](glibc-tcache-double-free-key.md)
mitigation; bypassing it means corrupting or zeroing the stored key first.

**3. Fastbin double-free / entry sanity.** Pushing to a fastbin checks the top
and the size class:

```text
"free(): double free or corruption (fasttop)"   // freed chunk == current fastbin top
"invalid fastbin entry (free)"                   // chunk size != expected fastbin size
```

The `fasttop` check blocks a *consecutive* double free of the same chunk, which
fastbin-dup sidesteps by freeing a different chunk
in between.

**4. Bin-walk and top checks.** Servicing allocations re-validates list links and
the wilderness:

```text
"malloc(): smallbin double linked list corrupted"   // bck->fd != victim
"malloc(): unsorted chunks"                          // unsorted-bin link mismatch
"malloc(): corrupted top size"                       // top chunk size implausible
"free(): invalid next size (normal)"                 // next chunk size out of range
```

**5. Trigger one.** A trivial double free into the tcache aborts:

```text
$ ./poc            # free(p); free(p);
free(): double free detected in tcache 2
Aborted (core dumped)
```

!!! warning "These are integrity checks, not access control"
    The checks only assert *internal consistency*. With sufficient adjacent
    control an attacker satisfies all of them — the checks raise the cost of a
    corruption, they do not make the heap safe.

## Detection

Each failure routes through `malloc_printerr`, which prints the exact diagnostic
to stderr and calls `abort()` (SIGABRT, core dump). The strings above are stable
grep targets in crash logs and core files; an abort in `malloc`/`free` with one
of these messages is a near-certain heap-corruption signal. `MALLOC_CHECK_` and
`mcheck`/`mtrace` add further instrumentation for debugging.

## Mitigation

(*Residual risk / bypass.*) The checks are local and metadata-only, so they fall
to attacks that keep metadata self-consistent: fastbin-dup
and fastbin-dup-consolidate evade the
`fasttop` check; tcache poisoning avoids the unlink path entirely by writing the
singly-linked tcache `next`, and clearing the stored key defeats the double-free
guard. Hardening
that closes some gaps includes [glibc-safe-linking](glibc-safe-linking.md)
(XOR-mangled `next` pointers) and the [glibc-tcache-double-free-key](glibc-tcache-double-free-key.md)
guard itself; see also fastbin-reverse-into-tcache.

## References

- glibc source. *`malloc/malloc.c`* (`unlink_chunk`, tcache and fastbin checks,
  `malloc_printerr` strings). —
  <https://sourceware.org/git/?p=glibc.git;a=blob;f=malloc/malloc.c>
- Bootlin Elixir cross-reference of `malloc/malloc.c`. —
  <https://elixir.bootlin.com/glibc/latest/source/malloc/malloc.c>
