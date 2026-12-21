# Spectre v2 branch-target injection

> Poison the branch-target buffer / indirect-branch predictor (CVE-2017-5715) so a kernel indirect branch speculatively executes an attacker-chosen gadget, leaking kernel memory through a cache side channel.

## Mechanism

Indirect branches (`jmp/call *reg`) are predicted via the branch-target buffer (BTB) and indirect-branch predictor, which are shared structures indexed by branch source address — and historically not isolated between privilege levels or SMT siblings.

!!! note
    The attacker, from user mode (or a sibling thread), repeatedly executes indirect branches at addresses that *alias* a kernel indirect branch, training the predictor to a chosen target — an attacker-selected **disclosure gadget** in kernel text. When the kernel later reaches the real indirect branch, it **speculatively** jumps to the poisoned target; that gadget speculatively reads sensitive kernel memory and encodes it in the cache. Architectural state is squashed, but the cache footprint persists, and the secret is recovered by timing (Flush+Reload). Unlike v1, the leak is not bounded to an array index — any reachable gadget can be steered to.

## Walkthrough

Conceptual cross-privilege leak:

1. **Locate** a kernel indirect branch reachable via a syscall and a suitable disclosure gadget in kernel text (KASLR must be broken first to know addresses).
2. **Poison:** in user mode, execute indirect branches whose source addresses collide (in the predictor's indexing) with the kernel branch, repeatedly steering to the gadget address.
3. **Flush** the probe array used by the gadget's covert channel.
4. **Trigger** the syscall; the kernel branch mispredicts into the gadget, which speculatively loads `probe[secret*stride]`.
5. **Recover** the secret by timing the probe array.

Expected result: secret kernel bytes leaked per round via the BTB-steered transient gadget.

## Mitigation

- **Retpoline** — replace indirect branches with a `call/ret` trampoline construct that traps speculation into a benign loop instead of the predictor's target.
- **IBRS / enhanced IBRS (eIBRS)** — hardware restricts indirect-branch prediction at higher privilege.
- **IBPB** — barrier that flushes the predictor between contexts (e.g. on context switch / `exec`).
- **STIBP** — prevents one SMT thread's branch predictions from steering its sibling.

These are selected per-CPU based on available CPU features (see the kernel's `spectre_v2` boot-parameter handling).

## References

- [Spectre Side Channels — Linux kernel documentation](https://www.kernel.org/doc/html/latest/admin-guide/hw-vuln/spectre.html)
