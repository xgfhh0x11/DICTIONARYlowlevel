# House of Banana

> Hijacking control flow at process exit by corrupting the dynamic linker's `link_map` chain so `_dl_fini` calls an attacker pointer.

## Mechanism

House of Banana corrupts the dynamic linker's bookkeeping in `_rtld_global`. At `exit()`,
`_dl_fini()` walks the loaded-object list (the `link_map` chain) and invokes each object's
destructor / `DT_FINI_ARRAY` function pointers. Overwriting
`_rtld_global._dl_ns[0]._ns_loaded` (the head of the list) to point at a forged `link_map`
in attacker memory makes `_dl_fini` call an attacker-chosen pointer.

!!! note
    Because `_rtld_global` lives in `ld.so`, this needs a libc/loader leak but no IO/FSOP
    and no `__free_hook`. Sources report applicability across glibc 2.23–2.36
    (`setcontext`-based ORW chaining requires glibc ≥ 2.29).

## Walkthrough

Use a single write primitive — typically a `large-bin-attack` — to set
`_rtld_global._dl_ns[0]._ns_loaded` to a fake `link_map` crafted to survive `_dl_fini`'s
checks:

- `l_real` = address of the fake `link_map` itself (passes `if (l == l->l_real)`)
- `l_init_called` set so the finalizer guard is taken
- `l_next` valid so the traversal doesn't crash on the next entry
- `l_info[DT_FINI_ARRAY]` → a forged `Elf_Dyn` whose `d_un.d_ptr + l_addr` points at the
  fake `fini_array`
- `l_info[DT_FINI_ARRAYSZ]` → controls the loop count (`d_un.d_val / sizeof(ElfW(Addr))`)

Result: `_dl_fini` executes `array[i]()` from the attacker's `fini_array`, giving code
execution at exit.

!!! warning
    `l_info[]` indices and `link_map` field offsets are glibc-version specific; verify
    against the target loader before use.

## Mitigation

`_dl_fini`'s `l == l->l_real` and `l_init_called` checks are the only guards, and both are
bypassed by forging the struct. The technique depends on a writable, leakable
`_rtld_global`; hardening that relocates/protects loader state or applies pointer integrity
to the `link_map` chain complicates it. Detection: `_ns_loaded` pointing into the heap
rather than loader data, or `fini_array` entries outside mapped executable ranges.

## References

- [House of Banana — Axura](https://4xura.com/pwn/pwn-heap-exploitation-house-of-banana/)
- [关于 house of banana 的学习总结 — ZIKH26's Blog](https://zikh26.github.io/posts/efb4678.html)
