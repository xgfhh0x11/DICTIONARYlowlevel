# Vtable hijacking

> Overwrite a C++ object's vtable pointer (or an entry in its vtable) so a virtual call dispatches to attacker-chosen code.

## Mechanism

Every C++ object of a class with virtual methods carries a hidden **vptr** at
offset 0 — a pointer to the class's *vtable*, an array of function pointers, one
per virtual method. A virtual call resolves the target *at runtime* by reading
the vptr from the object, indexing the vtable, and calling that pointer:

> "Every class with virtual methods has a hidden member variable: a pointer to a
> vtable, which is basically just an array of function pointers, one element for
> each of the class's virtual methods." — defuse.ca

The dispatch compiles to roughly:

```asm
mov  rax, [obj]        ; rax = vptr (object's first 8 bytes)
call [rax + offset]    ; call vtable[index]
```

Because the vptr lives in writable object memory and the call trusts it blindly,
corrupting the vptr to point at a **fake vtable** redirects every subsequent
virtual call through attacker-controlled function pointers.

!!! note
    Two routes reach the vptr. (1) **Direct overwrite** — a buffer overflow or
    arbitrary write clobbers the object's first 8 bytes. (2) **Use-after-free** —
    free the object, reclaim its slot with attacker-controlled data, and the
    dangling virtual call now reads an attacker vptr (`use-after-free`,
    `heap-grooming-feng-shui`). The idea dates to rix's "Smashing C++ VPTRs"
    (Phrack 56).

## Walkthrough

A minimal type whose vptr is corrupted to a sibling class's vtable so a benign
call invokes a dangerous method (defuse.ca's `Greeter`/`CommandExecutor` shape):

```cpp
struct Greeter        { virtual void sayHello(); char buf[0x40]; };
struct CommandExecutor{ virtual void execute();  /* runs system()  */ };

Greeter *g = new Greeter();
/* vulnerability: overflow into g->buf overwrites g's vptr (first 8 bytes) */
overflow(g, /*new vptr=*/ &CommandExecutor_vtable);

g->sayHello();   /* dispatches through the swapped vtable -> execute() runs */
```

Fully attacker-controlled fake vtable (the general primitive):

```cpp
void *fake_vtable[1] = { (void*)attacker_gadget };  /* in writable, leaked mem */
*(void**)victim = fake_vtable;                       /* set victim->vptr */
victim->any_virtual_method();                        /* calls attacker_gadget */
```

The fake vtable must reside at a known address (hence a prior `address-leak`),
and `attacker_gadget` is typically a `stack-pivot` or a one-shot that hands off to
a `return-oriented-programming` chain.

## Detection / Mitigation

Compiler/runtime CFI is the primary defense: Clang/GCC **`-fsanitize=cfi-vcall`**
verifies the vtable belongs to a legal type at each virtual call; MSVC
**Control Flow Guard** and VTable-protection (vtguard) similarly constrain
indirect targets. Research defenses (VTV "vtable verification", VTrust, VTable
interleaving, VTPin) enforce that a vptr points to a valid vtable for the static
type. Hardware CET IBT requires an `endbr` landing pad at every indirect target,
breaking jumps into mid-gadget addresses. Heap hardening (segregated caches, MTE,
quarantine) raises the bar against the UAF reclaim route.

## References

- [defuse.ca — Instance Replacement: Exploiting C++ VTABLEs](https://defuse.ca/exploiting-cpp-vtables.htm)
- [VTPin: Practical VTable Hijacking Protection for Binaries (ACSAC'16)](https://download.vusec.net/papers/vtpin_acsac16.pdf)
