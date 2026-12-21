# _IO_cookie_jumps abuse

> Forge a `_IO_cookie_file` (the `fopencookie` stream type) so that a stream operation calls an attacker-controlled callback with an attacker-controlled cookie as its first argument.

## Mechanism

!!! note
    `fopencookie()` builds a `struct _IO_cookie_file` whose vtable is `_IO_cookie_jumps`.
    Unlike a normal FILE, the four I/O callbacks (read/write/seek/close) are stored
    *inside the FILE object* in its `__io_functions` field, and the user `__cookie` pointer
    is passed as their first argument. When the stream is read/written/closed, the
    `_IO_cookie_read/write/seek/close` shims fetch the matching callback and invoke it as
    `fn(cookie, ...)`. This is a clean arbitrary-call primitive that does **not** require
    forging the outer vtable beyond pointing it at the legitimate (in-range)
    `_IO_cookie_jumps`: the attacker controls both the called pointer and its first arg.

## Walkthrough

Structures (glibc `libio/iofopncook.c`):

```c
typedef struct {
  cookie_read_function_t  *read;
  cookie_write_function_t *write;
  cookie_seek_function_t  *seek;
  cookie_close_function_t *close;
} cookie_io_functions_t;

struct _IO_cookie_file {
  struct _IO_FILE_plus __fp;
  void *__cookie;
  cookie_io_functions_t __io_functions;
};
```

To weaponize a forged cookie file:

1. Set the FILE `vtable = &_IO_cookie_jumps` (in range — passes the 2.24 check, see
   [io-vtable-check-bypass.md](io-vtable-check-bypass.md)).
2. Set `__cookie` = address of `"/bin/sh"`.
3. Set `__io_functions.write` (or `.close`, reached on `fclose`) = `system`.
4. Trigger a write/flush/close on the stream → `_IO_cookie_write(fp, ...)` calls
   `system("/bin/sh")`.

!!! warning
    Modern glibc **mangles** the cookie callbacks: `set_callbacks()` applies `PTR_MANGLE`
    on store and `_IO_cookie_*` apply `PTR_DEMANGLE` before the call. On these versions you
    must leak/zero the pointer guard first, or this becomes a guarded call rather than a
    direct one.

## Detection

- Indirect calls from `_IO_cookie_read/write/close` to non-callback addresses.
- glibc check builds; CFI over FILE virtual dispatch.

## Mitigation

- Pointer-guard mangling of the stored callbacks (current glibc) is the in-place defense.
- glibc 2.24+ vtable range check forces use of the real `_IO_cookie_jumps`.

## References

- [glibc libio/iofopncook.c (_IO_cookie_jumps, _IO_cookie_file)](https://elixir.bootlin.com/glibc/latest/source/libio/iofopncook.c)
