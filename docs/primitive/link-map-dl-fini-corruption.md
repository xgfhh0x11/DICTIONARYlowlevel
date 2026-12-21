# link_map / _dl_fini corruption

> Forge or corrupt a `link_map` node so the dynamic linker's exit-time finalizer walk calls an attacker-controlled pointer.

## Mechanism

!!! note "The invariant being broken"
    At normal process exit, glibc's dynamic linker runs each loaded object's
    destructors. **`_dl_fini()`** (`elf/dl-fini.c`) walks the **`link_map`** list from
    `_rtld_global._dl_ns[ns]._ns_loaded` following `l_next`, collects objects, sorts
    them, and for each map with `l_init_called` set invokes the finalizers. In modern
    glibc the call happens in **`_dl_call_fini()`** (`elf/dl-call_fini.c`), which reads
    `map->l_info[DT_FINI_ARRAY]`, computes the array as `map->l_addr + d_un.d_ptr`,
    reads the count from `DT_FINI_ARRAYSZ`, and **calls each entry as a function
    pointer in reverse order**, then honours the legacy `DT_FINI` entry. Because these
    pointers are derived from attacker-relevant `link_map` fields, corrupting them
    turns the exit-time walk into an **arbitrary call** — the **House of Banana**
    family.

## Walkthrough

High-level, drawn from the public House of Banana write-up and the glibc source:

1. Obtain a write primitive (write-ups commonly use a large-bin attack) able to
   overwrite a pointer inside `_rtld_global` (the loaded-objects list head) and to
   stage a fake structure.
2. Craft a **fake `link_map`** whose fields satisfy traversal and whose
   `l_info[DT_FINI_ARRAY]` / `DT_FINI_ARRAYSZ` reference an attacker-controlled
   function-pointer array.
3. Splice the fake node into the list so `_dl_fini()` visits it.
4. Trigger process exit (return from `main` / `exit`); `_dl_call_fini()` calls the
   forged finalizer(s), redirecting control (often into a one-gadget or a
   stack-pivot to ROP).

??? example "Fields that must stay consistent"
    `l_real` pointing at the fake node itself (passes the `l == l->l_real` check),
    `l_init_called` set, `l_info[DT_FINI_ARRAY]` pointing at a valid `Elf64_Dyn`-shaped
    entry, and a small matching `DT_FINI_ARRAYSZ`. Exact offsets are omitted.

## Detection

- Integrity checks on `_rtld_global` / `link_map` chain consistency
  (`l_next` / `l_real`) at exit.
- Heap-corruption detectors / hardened allocators flagging large-bin pointer
  manipulation.
- Anomalous control transfers originating from `_dl_fini` / `_dl_call_fini` into
  non-text or heap addresses (CFI / telemetry).

## Mitigation

- **CFI / CET shadow stacks + IBT** so forged finalizer pointers fail indirect-call
  validation.
- **Full RELRO** (makes GOT/relocation data read-only; reduces linker-data tamper
  surface).
- Allocator hardening (glibc large-bin pointer checks, safe-linking) to deny the write
  primitive.
- Loader-internal sanity checks and ASLR over loader/glibc structures.

## References

- [House of Banana — Heap Exploitation (Axura)](https://4xura.com/pwn/pwn-heap-exploitation-house-of-banana/)
- [glibc source — elf/dl-fini.c (Bootlin Elixir)](https://elixir.bootlin.com/glibc/latest/source/elf/dl-fini.c)
- [glibc source — elf/dl-call_fini.c (Bootlin Elixir)](https://elixir.bootlin.com/glibc/latest/source/elf/dl-call_fini.c)
