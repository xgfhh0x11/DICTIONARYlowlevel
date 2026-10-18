# Read-only after init

> `__ro_after_init`: data that must be writable during boot but never again is placed in the `.data..ro_after_init` section, which `mark_rodata_ro()` flips to read-only once `__init` finishes — protecting late-set pointers and ops tables from later corruption.

## Mechanism

!!! note "Why it works"
    Many kernel objects are written **only** during early initialization and then
    treated as constant forever after: function-pointer tables resolved at boot,
    feature flags, the vDSO image, security-relevant globals. They cannot simply
    be marked `const`, because — as the original patch author put it — "we do
    actually need to write to them" during `__init`; the compiler would place a
    truly-`const` object in `.rodata` and reject those writes.

    `__ro_after_init` resolves the tension with a **two-phase lifetime**. The
    variable lands in a dedicated section, `.data..ro_after_init`, which is
    writable for the whole boot. After all `__init` code has run, the kernel calls
    `mark_rodata_ro()`, which walks the kernel page tables and clears the writable
    bit on the pages backing that section. From that moment the data is
    hardware-enforced read-only.

    The invariant: *a value set exactly once at init becomes immutable for the
    life of the system*. An exploit that later tries to overwrite such a pointer
    — a classic data-only attack target — faults instead, because the write hits
    a read-only page.

## Walkthrough

**1. The macro.** It is just a section attribute:

```c
#define __ro_after_init __section(".data..ro_after_init")

/* usage */
static const struct foo_ops *foo_ops __ro_after_init;

static int __init foo_init(void)
{
        foo_ops = pick_ops();   /* legal: section is still writable here */
        return 0;
}
```

The pointer is assigned during `__init`; after init it can be read but not
written.

**2. The flip.** Late in boot, on the path that finalizes kernel memory
protections, the kernel marks the rodata region — and with it
`.data..ro_after_init` — non-writable:

```text
mark_rodata_ro()
    -> set the .rodata / .data..ro_after_init page range read-only
       (architecture page-table update)
```

This runs after `__init` code/data is freed, so every `__ro_after_init` write
must already have happened.

**3. Confirm placement.** The section appears in the kernel's symbol/section
map:

```text
$ grep ro_after_init /proc/kallsyms        # bounds symbols
... __start_ro_after_init
... __end_ro_after_init
# or inspect the linker map / readelf -S vmlinux for .data..ro_after_init
```

The original series even applied this to the x86 and arm vDSO specifically "to
kill an extant kernel exploitation method."

!!! warning "Only protects what is annotated"
    `__ro_after_init` covers a variable **only** if the author tagged it. A
    function-pointer table left in ordinary `.data` is still writable and remains
    a corruption target. It also protects nothing **during** `__init` — there is a
    boot-time window where the data is writable.

## Detection

The protection is structural rather than something that "fires." A write to an
`__ro_after_init` object after `mark_rodata_ro()` produces a page-fault /
oops with a write-to-read-only-page signature, which is itself a strong signal of
attempted memory corruption.

## Mitigation

(*Residual risk / bypass.*) The page is read-only in the **normal** mapping, but
the kernel keeps a writable alias of physical memory in the
direct map / physmap; an
attacker with arbitrary write who reaches the data through that alias, or who can
flip the page-table entry itself, bypasses the read-only marking. It is one layer
of [strict kernel RWX](strict-kernel-rwx.md), not a standalone defense.

## References

- LWN. *Post-init read-only memory.* — <https://lwn.net/Articles/676145/>
