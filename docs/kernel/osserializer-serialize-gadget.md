# OSSerializer::serialize() gadget (fake object call)

> A fake `OSSerializer` object whose virtual `serialize()` is invoked turns a single controlled C++ virtual call into an arbitrary function call with controlled arguments, because `serialize()` simply does `(*callback)(target, ref, s)`.

## Mechanism

!!! note "Why serialize() is the perfect fake-object gadget"
    In IOKit, kernel objects are C++ instances reached through a `vtable`
    pointer at offset 0 of the object. When you have a primitive that lets
    you point a kernel `this` at attacker-controlled memory (a *fake
    object*: from a UAF reclaim, an OOB write, or a sprayed buffer), any
    virtual call `obj->method()` becomes
    `( *(obj->vtable + idx) )(obj, ...)` — a call to an address you control,
    with `x0 = obj`. To weaponise that, you want a *real* kernel function
    whose body reads a function pointer and arguments out of the object and
    calls it. `OSSerializer::serialize()` is exactly that:

    ```c
    class OSSerializer : public OSObject {
        void *target;                 // offset 0x10
        void *ref;                    // offset 0x18
        OSSerializerCallback callback;// offset 0x20
        virtual bool serialize(OSSerialize *s) const;
    };

    bool OSSerializer::serialize(OSSerialize *s) const {
        return (*callback)(target, ref, s);   // call ptr(arg0, arg1, arg2)
    }
    ```

    On arm64 the body compiles to roughly:

    ```
    LDP  X1, X3, [X0,#0x18]   ; X1 = ref (arg1), X3 = callback (the fn ptr)
    LDR  X9, [X0,#0x10]       ; X9 = target (arg0)
    MOV  X0, X9               ; arg0 = target
    MOV  X2, X8               ; arg2 = the OSSerialize* (often ignored)
    BR   X3                   ; tail-call the controlled function pointer
    ```

    So if you control the bytes at offsets 0x10/0x18/0x20 of the fake
    object, `serialize()` calls **`callback(target, ref, ...)`** — an
    arbitrary function with two fully controlled arguments. The classic
    follow-on is to point `callback` at `copyin`/`copyout` (or a stack-pivot
    gadget), turning one virtual call into kernel-controlled memory movement
    and, ultimately, a full read/write or code-execution chain.

## Walkthrough

The exploit needs (a) a fake `OSSerializer` in known kernel memory,
(b) its vtable wired so the triggered virtual slot lands on the real
`OSSerializer::serialize`, and (c) a way to trigger a virtual call.

```c
/* Fake object, all fields in attacker-controlled memory at known kaddr */
struct fake_osserializer {
    uint64_t vtable;     // +0x00 -> resolves so vtable[idx] == &serialize
    uint64_t pad8;       // +0x08
    uint64_t target;     // +0x10 -> arg0 to the called function
    uint64_t ref;        // +0x18 -> arg1 to the called function
    uint64_t callback;   // +0x20 -> the function to call
};
```

1. **Resolve addresses.** Leak the KASLR slide (e.g. from a real
   `AGXCommandQueue` vtable pointer) and compute the runtime address of
   `OSSerializer::serialize`. Interleave the fake object's "vtable" with its
   own data so the slot used by the trigger points at `&serialize`.

2. **Plant the call.** Set `callback = copyout`, `target = kernel_src`,
   `ref = user_dst` (or vice versa for `copyin`), so the gadget copies
   kernel memory out to userland — bootstrapping an arbitrary read.

3. **Trigger.** Cause the kernel to invoke a virtual method on the fake
   object. In the canonical Project Zero example, replacing an
   `AGXCommandQueue` so the MIG layer's `::release()` (or a `getMetaClass`
   style virtual call) runs against the fake object fires the gadget.

```
trigger virtual call  ->  OSSerializer::serialize(fakeobj, s)
                      ->  copyout(kernel_src, user_dst, len)   (arg0,arg1)
```

!!! warning "One call at a time"
    The gadget yields a single controlled call per trigger. Real exploits
    repeat it (or chain into a JOP/stack-pivot sequence) to build a stable
    read/write primitive; on PAC-hardened devices the controlled `callback`
    must itself survive Pointer Authentication, so this gadget is typically
    combined with a PAC bypass.

## Detection

- This is a memory-corruption post-exploitation primitive; there is no
  syscall signature. Detection is upstream: catching the IOKit UAF/OOB that
  produced the fake object (zone poisoning, freelist corruption panics).

## Mitigation

- **PAC** on function pointers/vtables: on devices with kernel PAC the
  `callback`/vtable entries are signed, so a forged value fails
  authentication unless combined with a separate PAC bypass.
- **kalloc_type / pointer-vs-data zone isolation** makes it harder to place
  a fake object of the right shape where the victim pointer is read.

## References

- [Exception-oriented exploitation on iOS — Project Zero (OSSerializer::serialize gadget)](https://projectzero.google/2017/04/exception-oriented-exploitation-on-ios.html)
- [Exploiting Intel Graphics Kernel Extensions on macOS — RET2 Systems](https://blog.ret2.io/2022/06/29/pwn2own-2021-safari-sandbox-intel-graphics-exploit/)
