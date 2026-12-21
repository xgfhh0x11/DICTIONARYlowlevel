# Guest state reconstruction (semantic gap bridging)

> Rebuild high-level OS abstractions — process lists, loaded modules, page tables — from the raw RAM and register bytes a VMM sees, by applying out-of-band knowledge of the guest kernel's data structures and symbols. This translation problem is the "semantic gap."

## Mechanism

!!! note "Why the gap exists"
    A virtual machine monitor observes a guest at the *hardware* abstraction
    level: physical memory as raw bytes, architectural registers (`CR3`, `RIP`,
    segment/descriptor state), and instruction traps. It has **no native notion**
    of a "process," a "thread," an "open file," or a "loaded driver" — those are
    software conventions defined entirely by the guest OS. Garfinkel and Rosenblum
    introduced *virtual machine introspection* (inspecting a VM's runtime state
    from outside, e.g. for intrusion detection) and the difficulty of turning the
    VMM's low-level view into something meaningful became known as the **semantic
    gap** problem.

    Bridging the gap requires importing the guest OS's *internal layout* as
    external knowledge:

    - **Kernel symbols / offsets:** the address of `init_task` (Linux) or
      `PsActiveProcessHead` (Windows), and the byte offsets of fields within
      `task_struct` / `EPROCESS` (e.g. the list-link, name, and PID fields). On
      Linux these come from `System.map` / kernel debug info; on Windows from PDB
      symbols. They are version-specific and shift across patches and builds.
    - **Object traversal:** with a head pointer and a field offset, the monitor
      walks the kernel's linked list of process objects directly out of guest
      RAM, reconstructing the live process list the same way an in-guest
      enumerator would — but without trusting in-guest code.
    - **Address translation:** to read a process's *virtual* memory the monitor
      must perform the page-table walk itself, using the guest's `CR3` (the
      directory base / KPGD) to resolve guest-virtual → guest-physical, then
      EPT/host paging to reach actual host frames.

    Early systems leaned on existing forensic tooling — Garfinkel & Rosenblum's
    introspection used the `crash` utility to read OS structures from the VMM —
    and modern frameworks (Volatility, LibVMI) ship per-OS "profiles" encoding
    exactly these symbols and offsets so they can extract the process tree and
    kernel object lists.

The reconstruction is only as trustworthy as the offset data: a wrong profile, a
patched kernel, or attacker-manipulated structures (Direct Kernel Object
Manipulation) silently corrupt the reconstructed view.

## Walkthrough

!!! warning "Out-of-guest analysis; correctness depends on accurate symbols"
    Concepts below follow the public VMI literature (Garfinkel & Rosenblum;
    Volatility/LibVMI profiles). Field offsets are *always* resolved from a
    matching symbol source — never hardcoded blindly.

**1. Anchor on the kernel.** Read the guest's directory base (`CR3`/KPGD) for
the kernel context and locate the process-list head symbol for the guest build.

**2. Walk the process list.** Conceptually (LibVMI-style), translate the head,
read the link, and stride by the in-struct offset:

```c
// Linux: stride init_task -> task_struct.tasks (list_head) -> name/pid
addr_t list_head = ksym2addr("init_task") + offset("task_struct", "tasks");
addr_t cur = list_head;
do {
    addr_t ts = cur - offset("task_struct", "tasks");      // container_of
    read_str (vmi, ts + offset("task_struct","comm"), name);
    read_u32 (vmi, ts + offset("task_struct","pid"),  &pid);
    read_addr(vmi, cur, &cur);                              // next link
} while (cur != list_head);
```

The Windows equivalent walks `PsActiveProcessHead` through the `ActiveProcessLinks`
field of each `EPROCESS`, reading `ImageFileName` and `UniqueProcessId`.

??? example "Reconstructed process list (illustrative)"
    ```text
    [vmi] CR3=0x1aa000  symbol init_task=0xffffffff8...  off(tasks)=0x...
    PID    NAME
    1      systemd
    412    sshd
    1337   suspicious
    ...reconstructed purely by striding kernel structures in guest RAM...
    ```

**3. Read a process's memory.** Switch to the target's directory base and perform
the guest page-table walk yourself to resolve a guest-virtual address to a frame,
then read it — closing the gap from "raw RAM" up to "this process's `.text`."

## Detection

- **In-guest:** reconstruction is *passive reads* of RAM, so a guest generally
  cannot observe it directly. It can, however, detect the *enabling* mechanisms —
  e.g. EPT traps or stepping used to catch state at a consistent point (see
  timing tells for MTF stepping).
- **From the host:** the act of reconstruction is benign monitoring; what host
  operators watch for instead is *manipulation* — discrepancies between the
  introspected list and in-guest enumeration reveal DKOM-style hiding.

## Mitigation

- **Anti-introspection (guest/evasion):** because reconstruction depends on exact
  offsets, structure-layout randomization, encrypted/obfuscated kernel objects,
  or DKOM can break or mislead naive reconstructors.
- **Trustworthy introspection (defender):** pin profiles to the exact guest build
  (validate via kernel version/symbol hashes), cross-check multiple independent
  structures (scheduler list vs. handle table vs. page tables) so a single
  tampered list does not yield a false-clean view, and capture state at a quiesced
  point to avoid races.

## References

- Garfinkel & Rosenblum, "A Virtual Machine Introspection Based Architecture for Intrusion Detection" (coined VMI; used `crash` to read OS structures) — referenced via <https://en.wikipedia.org/wiki/Virtual_machine_introspection>
- "Virtuoso: Narrowing the Semantic Gap in Virtual Machine Introspection" — <https://sites.cc.gatech.edu/~brendan/virtuoso.pdf>
- Virtual Machine Introspection / semantic gap overview (Volatility profiles, OS-structure reconstruction) — <https://en.wikipedia.org/wiki/Virtual_machine_introspection>
