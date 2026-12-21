# Control Jujutsu

> Even fully-precise analysis-based fine-grained CFI still permits RCE, because real programs contain generic indirect call sites the CFG legitimately connects to dangerous targets — the ACICS gadget.

## Mechanism

!!! note
    Control Jujutsu (Evans et al., CCS 2015) exploits the *incompleteness of
    scalable pointer analysis* (the DSA algorithm in LLVM) plus common
    software-engineering patterns (modular dispatch via registered function-pointer
    hooks, macro-generated wrappers). It introduces the **Argument Corruptible
    Indirect Call Site (ACICS)** gadget: an indirect call site where (1) the
    forward-edge function pointer and its arguments live on the heap or in a
    global (reachable from many data flows), (2) the arguments can be altered
    without crashing before the call, and (3) the site is reachable from external
    input. Because the over-approximate CFG includes an edge from a generic
    dispatch site to a powerful target, redirecting the corruptible pointer+args
    to that target **does not violate the CFG** — forward- and backward-edge CFI
    both pass.

The invariant a precise CFI tries to enforce (every edge corresponds to some
benign run) is still too permissive when real dispatch code legitimately wires
generic call sites to dangerous functions.

## Walkthrough

Worked example against Apache HTTPD 2.4.12 (from the paper):

- Apache's hook system generates, via `AP_IMPLEMENT_HOOK_RUN_FIRST`, the wrapper
  `ap_run_dirwalk_stat()`, which iterates registered function pointers in the
  global `_hooks` struct and calls each indirectly — the ICS at
  `dirwalk_stat` (`server/request.c:616`).
- The chosen **target** is `piped_log_spawn`, which launches an external program
  with config-supplied arguments (i.e. an `exec`/`system` RCE primitive).
- The `piped_log` struct's first field is an `apr_pool_t*`, a layout shared by
  many Apache structs, so the corruptible site reaching it needs fewer valid
  pointer values and no `apr_pool_t` leak.
- The DSA-generated CFG legitimately allows `dirwalk_stat → piped_log_spawn`, so
  the hijack stays CFG-valid and yields RCE on a CFI-protected server. (A second
  PoC targets Nginx.)

The authors built an **ACICS Discovery Tool** using GDB reverse-execution and
backward reaching-definition dataflow to locate gadgets and measure liveness.

## Mitigation

Use *unsound* pointer analysis to generate more restrictive CFGs (removes
over-conservative edges) at the cost of false positives. Fundamentally the paper
argues fine-grained [Clang CFI](clang-cfi.md)-style enforcement is insufficient
without **data integrity**. Compare [Control-Flow Bending](control-flow-bending.md),
which attacks even a *perfect* static CFG.

## References

- [Control Jujutsu: On the Weaknesses of Fine-Grained Control Flow Integrity (Evans et al., CCS 2015)](https://people.csail.mit.edu/stelios/papers/jujutsu_ccs15.pdf)
- [ACM DL record](https://dl.acm.org/doi/10.1145/2810103.2813671)
