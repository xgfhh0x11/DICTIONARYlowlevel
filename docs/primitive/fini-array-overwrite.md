# fini_array overwrite

> Overwrite a .fini_array destructor pointer so it is called at program exit.

## Mechanism

`.fini_array` (the modern replacement for legacy `.dtors`, from `DT_FINI_ARRAY`) is an
ELF section holding an array of destructor function pointers that the C runtime walks
and calls **after `main()` returns**, during termination. If you have an arbitrary
write but no function call after the vulnerable point (so a GOT overwrite never
fires), overwriting a `.fini_array` entry redirects control flow because those
pointers *are* invoked at exit.

!!! note
    A classic trick points the first entry back at `main()` to loop the program and
    obtain unlimited arbitrary writes, then a final overwrite pivots into a ROP
    chain. On non-PIE binaries `.fini_array` is at a fixed address.

## Walkthrough

With an arbitrary write (e.g. a format-string `%n` or an OOB write), clobber the
`.fini_array` slot:

```python
# overwrite the .fini_array slot
overwrite(fini_array_addr, p64(fini_array_caller) + p64(main_addr))
```

When `main()` returns, the runtime iterates `.fini_array` and calls the overwritten
pointer instead of terminating. In the canonical writeup this loops back to `main()`
for repeated arbitrary writes, then a final overwrite with a `leave; ret` gadget
pivots the stack into a ROP chain calling `execve("/bin/sh", NULL, NULL)`.

??? example "ELF layout"
    `readelf -S ./bin | grep fini_array` shows the section address; entries are
    `8`-byte function pointers walked in reverse by `__libc_csu_fini` /
    `__do_global_dtors_aux`.

## Mitigation

Full RELRO maps `.fini_array` read-only after startup (the relocation/GOT hardening
also covers it), defeating the overwrite. PIE randomizes the address, requiring a
leak. CFI on the indirect destructor call limits the redirect.

## References

- [ian.nl: Arbitrary write via .fini_array](https://ian.nl/blog/arbitrary-write-fini-array)
- [Introduction to the ELF Format Part V](http://blog.k3170makan.com/2018/10/introduction-to-elf-format-part-v.html)
