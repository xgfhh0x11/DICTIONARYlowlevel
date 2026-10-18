# Glibc tcache double-free key

> glibc 2.29+ adds a `key` field to each freed tcache chunk set to the per-thread tcache address, so freeing the same chunk twice into the tcache is caught.

## Mechanism

Before glibc 2.29 the tcache had *no* double-free check: freeing a chunk twice simply linked it into the per-thread tcache bin twice, the canonical setup for tcache-poisoning. Commit `bcdaad21` (DJ Delorie, 2018-11-20, shipped in glibc 2.29) added a second field to the freed-chunk metadata:

```c
typedef struct tcache_entry
{
  struct tcache_entry *next;
  /* This field exists to detect double frees.  */
  struct tcache_perthread_struct *key;
} tcache_entry;
```

On free into the tcache, `tcache_put` writes the key; on allocation `tcache_get` clears it:

```c
e->key = tcache;   /* tcache_put: mark "this chunk is in MY tcache" */
e->key = NULL;     /* tcache_get: clear on hand-out */
```

In `_int_free`, before pushing a chunk onto the tcache, the key is examined:

```c
if (__glibc_unlikely (e->key == tcache && tcache))
  {
    /* possible double free -- walk the bin to confirm */
    ...
    malloc_printerr ("free(): double free detected in tcache 2");
  }
```

!!! note "Invariant enforced"
    A chunk currently sitting in this thread's tcache has `key == tcache`. A second `free()` of it sees that marker, triggers a confirming walk of `entries[tc_idx]`, and aborts with *"free(): double free detected in tcache 2"*. So a *naive* tcache double-free is turned from a silent exploit primitive into a crash.

The `key == tcache` test is a fast filter (it can match by coincidence), which is why a list traversal confirms an actual duplicate before aborting. In later glibc the key is randomized per-thread (`tcache->key`) rather than the raw struct pointer, hardening against trivial key forgery.

## Walkthrough

Trigger the check directly:

```c
#include <stdlib.h>
int main(void) {
    void *a = malloc(0x20);
    free(a);
    free(a);            /* second free of the same tcache chunk */
    return 0;
}
```

??? example "Expected output (glibc >= 2.29)"
    ```text
    free(): double free detected in tcache 2
    Aborted (core dumped)
    ```
    On glibc < 2.29 the same program does not abort here; the chunk is simply linked twice.

!!! warning "Bypassable with a write primitive"
    The check only inspects `e->key`. With a UAF or heap-overflow write that overwrites the freed chunk's `key` to any value other than the tcache address (or `NULL`), the `key == tcache` test fails and the chunk can be freed again — the classic glibc 2.29 double-free bypass. The mitigation stops *accidental*/naive double frees, not an attacker who already controls the freed chunk's contents.

## Detection

A spurious abort with *"free(): double free detected in tcache 2"* in a crash log indicates either a genuine bug or an exploitation attempt that didn't clear `key`. Run under ASan/`MALLOC_CHECK_`/glibc's own messages during fuzzing to surface these early.

## Mitigation

Combine with `glibc-safe-linking` (mangled `fd`) and the per-thread key randomization in newer glibc; ultimately fix the underlying use-after-free / overflow, since a controlled write over `key` defeats this check alone.

## References

- [glibc commit bcdaad21 — malloc: tcache double free check (DJ Delorie)](https://gitlab.com/freedesktop-sdk/mirrors/sourceware/glibc/commit/bcdaad21d4635931d1bd3b54a7894276925d081d)
- [Tcache Keys — ir0nstone binary exploitation notes](https://ir0nstone.gitbook.io/notes/binexp/heap/tcache-keys)
