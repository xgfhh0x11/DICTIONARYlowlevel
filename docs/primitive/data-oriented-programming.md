# Data-Oriented Programming (DOP)

> Turing-complete non-control-data attacks: corrupt only data, repeatedly, inside a loop.

## Mechanism

DOP is a systematic method for building Turing-complete **non-control-data** attacks.
It never corrupts a return address or code pointer — it only corrupts *data*,
repeatedly, by exploiting one memory error inside an existing loop. **Data-oriented
gadgets** are short existing instruction sequences that simulate the operations of a
minimal Turing-complete language (MINDOP): arithmetic/logic, assignment, load,
store, and conditional jump, all over attacker-aimed pointers.

!!! note
    Because no code pointer is ever hijacked, DOP defeats CFI, shadow stacks, and
    DEP/W^X entirely — every instruction executed is one the program legitimately
    runs. A **gadget dispatcher** (an existing loop + selector) sequences gadgets;
    each iteration the memory error steers the selector to the next gadget.

## Walkthrough

MINDOP virtual operations map to real data-oriented gadgets:

| Semantics | C form | Data-oriented gadget |
|---|---|---|
| arithmetic/logic | `a op b` | `*p op *q` |
| assignment | `a = b` | `*p = *q` |
| load | `a = *b` | `*p = **q` |
| store | `*a = b` | `**p = *q` |
| conditional jump | `if a goto L` | `vpc = &input if *p` |

A representative target: the gadgets are normal code; the `while` is the dispatcher.

```c
struct server { int *cur_max, total, typ; } *srv;
int connect_limit = MAX_CONN; int *size, *type;
char buf[MAXLEN];
size = &buf[8]; type = &buf[12];
while (connect_limit--) {
    readData(socketfd, buf);     // overflow -> corrupts size/type/srv pointers
    if (*type == NONE) break;
    if (*type == STREAM)
        *size = *(srv->cur_max); // load gadget
    else {
        srv->typ   = *type;      // assignment gadget
        srv->total += *size;     // addition gadget
    }
}
```

By overflowing `buf` each loop iteration the attacker reaims `size`/`type`/`srv` and
chains load/assign/add gadgets. The authors found 7518 gadgets and 5052 dispatchers
across 9 programs; 2 were confirmed Turing-complete. End-to-end attacks bypassed ASLR
*without* a leak, ran a network bot, and flipped memory permissions.

## Mitigation

Memory-safety (bounds checking, MTE, safe languages) removes the underlying memory
error. Fine-grained data-flow integrity (DFI) and data-space randomization raise
the bar; control-flow defenses (CFI, shadow stacks, DEP) do **not** apply.

## References

- [Hu et al., "Data-Oriented Programming", IEEE S&P 2016](https://www.shwetashinde.org/publications/dop_oakland16.pdf)
- [Authors' project page](https://huhong789.github.io/advanced-DOP/)
