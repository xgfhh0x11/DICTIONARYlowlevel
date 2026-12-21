# _IO_proc_jumps

> Forge a `popen` stream (`_IO_proc_jumps` vtable) so the close path (`_IO_new_proc_close`) operates on an attacker-controlled `_IO_proc_file` and its stored `pid`.

## Mechanism

!!! note
    `popen()` allocates a `struct _IO_proc_file` — a FILE extended with a child `pid` — and
    installs the `_IO_proc_jumps` vtable. The distinguishing slot is `__close`, mapped to
    `_IO_new_proc_close`: on `pclose`/`fclose` it walks the global proc-file list, removes
    the entry, and `waitpid()`s on the stored `pid`. Because the proc-file (including its
    `pid` and `next` link) lives in attacker-influenceable libc/heap memory, forging it
    lets an attacker drive the close path — manipulating the proc-file linked list and the
    value passed to `waitpid`. Pointing a forged FILE's vtable at the legitimate
    `_IO_proc_jumps` keeps it inside the 2.24 vtable range.

## Walkthrough

Structure (glibc `libio/iopopen.c`):

```c
struct _IO_proc_file {
  struct _IO_FILE_plus file;
  pid_t pid;
  struct _IO_proc_file *next;
};
/* vtable slot of interest:  __close -> _IO_new_proc_close */
```

`_IO_new_proc_close` (conceptual):

```c
int _IO_new_proc_close (FILE *fp) {
  struct _IO_proc_file **ptr = &proc_file_chain;
  for (; *ptr != (_IO_proc_file *) fp; ptr = &(*ptr)->next)  /* list walk */
    ;
  *ptr = (*ptr)->next;                                       /* unlink     */
  do wait_status = waitpid (((_IO_proc_file *) fp)->pid, ...);/* uses pid   */
  ...
}
```

Abuse path:

1. Forge a `_IO_proc_file` with `vtable = &_IO_proc_jumps` (in range) and a chosen
   `next`/`pid`.
2. Insert it (or corrupt `proc_file_chain`) so the list walk/unlink writes a controlled
   pointer (`*ptr = (*ptr)->next`) — a constrained write-where via the unlink.
3. Trigger `fclose`/`pclose`.

!!! warning
    The proc path is less directly weaponizable than `_IO_str_jumps`/`_IO_wfile_jumps`
    (it yields a list-unlink write and `waitpid` influence, not a clean arbitrary call); it
    is mainly relevant when only the close path is reachable.

## Detection

- `_IO_new_proc_close` operating on a proc-file not created by `popen`; corrupted
  `proc_file_chain`.

## Mitigation

- glibc 2.24+ vtable range check; hardened FILE handling; full RELRO.

## References

- [glibc libio/iopopen.c (_IO_proc_jumps, _IO_proc_file, _IO_new_proc_close)](https://elixir.bootlin.com/glibc/latest/source/libio/iopopen.c)
