# bpf_probe_read arbitrary kernel memory read

> A tracing BPF program calls the `bpf_probe_read` helper with an attacker-chosen kernel address to fault-safely read arbitrary kernel memory and exfiltrate it via a BPF map.

## Mechanism

!!! note
    For **tracing** BPF programs (kprobes, tracepoints, perf events), `bpf_probe_read`
    safely reads `size` bytes from a kernel-space address into a BPF-controlled
    destination. "Safely" means a fault during the access is caught and returned as an
    error instead of oopsing the kernel — but the **target address is program-controlled**,
    so a tracing program can read *arbitrary* kernel memory and exfiltrate it (e.g. through
    a BPF map), defeating KASLR or dumping secrets. The kernel BPF design FAQ states it
    directly: "Tracing bpf programs can read arbitrary memory with `bpf_probe_read()`."

## Walkthrough

Helper prototype (from `bpf-helpers(7)`):

```c
long bpf_probe_read(void *dst, u32 size, const void *unsafe_ptr);
/* "For tracing programs, safely attempt to read size bytes from kernel
    space address unsafe_ptr and store the data in dst."
    Returns 0 on success, or a negative error on failure. */
```

Inside a tracing program, read a chosen kernel address and stash it for userspace:

```c
SEC("kprobe/some_func")
int probe(struct pt_regs *ctx) {
    char leak[64];
    bpf_probe_read(leak, sizeof(leak), (void *)TARGET_KERNEL_ADDR);
    bpf_map_update_elem(&out_map, &key, leak, BPF_ANY);  /* exfiltrate */
    return 0;
}
```

Userspace then reads `out_map` to retrieve the leaked bytes. The man page advises using
the explicit `bpf_probe_read_kernel()` / `bpf_probe_read_user()` variants, which split
kernel vs user reads.

!!! warning
    Only **tracing** BPF programs get this helper. The BPF design FAQ notes networking
    programs "cannot read arbitrary memory, since they don't have access to these helpers"
    — the arbitrary-read power is specific to the tracing program types.

## Detection

Loading tracing BPF programs is auditable (BPF program load events, attached kprobes);
unexpected kprobe/tracepoint programs reading and exporting kernel memory are a signal.

## Mitigation

Per the kernel BPF design FAQ, "Tracing BPF programs are root only" — the helper is gated
to privileged contexts. Restrict BPF/tracing capabilities (`CAP_BPF`, `CAP_PERFMON`,
`CAP_SYS_ADMIN`), set `kernel.unprivileged_bpf_disabled=1`, and gate
`kernel.perf_event_paranoid` so unprivileged users cannot attach tracing programs.

## References

- [bpf-helpers(7) — Linux manual page](https://man7.org/linux/man-pages/man7/bpf-helpers.7.html)
- [BPF Design Q&A (kernel.org)](https://www.kernel.org/doc/html/latest/bpf/bpf_design_QA.html)
