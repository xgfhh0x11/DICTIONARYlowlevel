# Arbitrary call via UAF

> Free a kernel object that embeds a function pointer, reclaim its slot with attacker-controlled data, then trigger the indirect call to obtain RIP control.

## Mechanism

!!! note
    A use-after-free on an object containing a function pointer (an `ops` table pointer or
    a callback) becomes RIP control when the attacker (1) frees the object while a dangling
    reference remains, (2) reclaims the freed slot with controlled bytes of the **same
    kmalloc size**, and (3) drives the code path that performs the indirect/virtual call
    through the corrupted pointer. The invariant is the size match: the reclaim object must
    land in the same kmalloc cache as the freed object so it overlaps the function pointer.

## Walkthrough

A canonical target is `tty_struct` (`kmalloc-1024`), reached via a UAF on a 0x400-byte
driver buffer:

```c
int magic;                          /* off 0x00, must stay 0x5401 */
struct kref kref;
struct device *dev;
struct tty_driver *driver;
const struct tty_operations *ops;   /* off 0x18  <-- hijack target */
```

Flow: open `fd1` (allocates the buffer), open `fd2` (reallocates the same pointer),
`close(fd1)` to free while `fd2` dangles. Reclaim the slot with a forged `tty_struct`
whose `ops` points at a controlled `tty_operations` table; then call `ioctl()` on the tty
to fire the function pointer at slot `12 * sizeof(uint64_t)` with controlled `cmd`/`arg`.

Because SMEP/SMAP force the fake table and ROP chain to live in **kernel** memory, first
leak `tty_struct->ops` (points into `.rodata` at a fixed offset) to recover the kernel
base, and use a `msg_msg` heap-address leak to learn where the sprayed chain sits. Then
forge `ops->ioctl` as a stack-pivot gadget:

```text
0x14fbea: push rdx; xor eax, 0x415b004f; pop rsp; pop rbp; ret;
```

```c
ioctl(tty_fd, 0xcafebabe, rop_addr - 8);  /* rdx = rop_addr - 8 -> pivot RSP onto ROP */
```

!!! warning
    Set the corrupted object's `close`/`shutdown`/`cleanup` pointers to a `ret` gadget;
    otherwise object teardown dereferences garbage and panics the kernel (and signals the
    attack).

## Detection

The required leak + spray + indirect-call sequence (e.g. tty allocation, `msg_msg`
address leaks, an unusual `ioctl` cmd) is detectable; a panic from teardown without proper
`ret` stubs is a loud signal.

## Mitigation

- **SMEP** forces ROP rather than a jump to userspace shellcode; **SMAP** blocks the
  kernel dereferencing userspace, so the fake `ops` table and chain must be in kernel
  memory.
- **KASLR** forces the `ops` leak before any gadget address is usable.
- **CFI** (forward-edge control-flow integrity) rejects indirect calls to non-conforming
  targets, breaking the hijacked call. Slab freelist randomization and hardened freelist
  pointers reduce reclaim reliability.

## References

- [PAWNYABLE UAF Walkthrough (Holstein v3)](https://h0mbre.github.io/PAWNYABLE_UAF_Walkthrough/)
