# Arbitrary read primitive

> A "read-where": influence a pointer the program dereferences and discloses, turning a read into reading from any attacker-chosen address.

## Mechanism

!!! note
    A read primitive exists wherever a *dereferenced address* and the *output
    of the dereferenced value* are both attacker-reachable. The canonical
    vector is a format string: variadic `printf`-family functions consume
    arguments positionally, but `printf` cannot know how many real arguments
    were passed, so excess specifiers read adjacent memory. `%s` treats its
    argument as a **pointer** and prints the string at that address. If the
    attacker also controls a value on the stack (their input buffer), they
    place a target address there and aim `%N$s` at it — reading any mapped
    address.

The invariant: a read becomes *arbitrary* once the address it dereferences is
attacker-controlled and the result is observable. Other shapes: a
controlled index/pointer field in a struct that is later dereferenced; an
out-of-bounds read; or simply reading a GOT entry to leak a resolved libc
symbol (an [address leak](address-leak.md)).

## Walkthrough

```c
char buf[128];
fgets(buf, sizeof buf, stdin);
printf(buf);              // BUG: user input as format string
```

```text
# Leak raw stack slots (direct param access at offset 6):
input:    %6$p
output:   0x7ffd1234abcd        # a stack/canary/libc pointer

# Arbitrary read: put target in our buffer, deref it with %s
# layout: ["%7$s" + padding][ p64(0x404018) ]   (0x404018 = a GOT entry)
input:    %7$s<pad>\x18\x40\x40\x00\x00\x00\x00\x00
output:   <8 bytes at 0x404018>    # resolved libc address of that function
```

Expected behavior: `%N$p` discloses the Nth slot (canary/libc/PIE leak);
`%N$s` follows the controlled pointer and dumps memory at an attacker-chosen
address.

!!! warning
    `printf` stops at a NULL byte, so place the format directives *first* and
    the raw target address *last* in the payload, and account for the offset
    shift the address bytes introduce.

## Mitigation

- Never pass attacker input as a format string (`printf("%s", buf)`).
- `-Wformat -Wformat-security` flags `printf(user)` at compile time;
  FORTIFY_SOURCE restricts some `%n` cases but not reads.
- The primitive depends on a disclosure path — restricting output and
  bounds-checking indices removes it.

## References

- [Format String Bug — ir0nstone Notes](https://ir0nstone.gitbook.io/notes/binexp/stack/format-string)
- [Format String Exploitation: A Hands-On Exploration for Linux (NVISO Labs)](https://blog.nviso.eu/2024/05/23/format-string-exploitation-a-hands-on-exploration-for-linux/)
