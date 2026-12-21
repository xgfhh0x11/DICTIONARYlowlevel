# Android Binder ret2bpf UAF (CVE-2021-0399)

> A decade-old race in Android's `xt_qtaguid` socket-tagging code frees a `uid_tag_data`/`tag_ref` object while a dangling reference survives; on ARM64 kernels with `CONFIG_ARM64_UAO` the classic `addr_limit` overwrite is blocked, so the exploit pivots to **ret2bpf** — a JIT-compiled eBPF program as the controllable kernel payload — to win arbitrary R/W and root.

## Mechanism

!!! note "Why a qtaguid spinlock race becomes a UAF, and why UAO forces ret2bpf"
    `xt_qtaguid` is the Android-specific netfilter module that accounts network
    traffic per UID by *tagging* sockets. The control device
    `/dev/xt_qtaguid` accepts text commands (`ctrl_cmd_tag` / `ctrl_cmd_untag`),
    which manipulate three reference-counted structures: `sock_tag` (a tagged
    socket), `tag_ref` / `tag_ref_tree` (per-tag refcount), and `uid_tag_data`
    (per-UID accounting that owns the `tag_ref` entries).

    The bug (NVD: *"In `qtaguid_untag` of `xt_qtaguid.c`, there is a possible
    memory corruption due to a use after free"*, CWE-416) is a **locking race**:
    the fix commit states `ctrl_cmd_tag` *"doesn't correctly grab the spinlocks
    when tagging a socket,"* allowing the `tag_ref` entry of a socket to be left
    pointing at a `uid_tag_data` entry that another thread concurrently
    **frees**. Two threads tagging/untagging the same socket race so one frees
    `uid_tag_data` while the other still references its (now dangling)
    `tag_ref_entry` — a [use-after-free](../primitive/use-after-free.md). The invariant
    broken: **every reader/freer of a shared refcounted node must hold the
    structure's spinlock for the whole lookup-and-mutate window**; partial lock
    coverage lets a free overlap a use.

    Turning that UAF into root on a 64-bit Android Pie device runs into a
    mitigation wall. The cheap classic primitive — reallocate the freed object,
    overwrite `thread_info->addr_limit` to `~0`, and then read/write all of
    kernel memory through ordinary `copy_to/from_user` — is **defeated by
    `CONFIG_ARM64_UAO`** (User Access Override). With UAO, `uaccess` routines
    that are supposed to honor `addr_limit` instead execute `LDTR`/`STTR`
    user-access instructions that are checked against the *page tables*, so a
    forged kernel `addr_limit` no longer grants kernel access from a usercopy.
    The `addr_limit`-overwrite primitive is neutered.

    **ret2bpf** sidesteps UAO. Instead of corrupting `addr_limit`, the exploit
    hijacks control flow (via the UAF) into a **JIT-compiled eBPF program**.
    eBPF programs are compiled by the kernel BPF JIT into native code living in
    *executable kernel pages*, and the attacker fully controls the program's
    instructions (modulo the verifier). By "returning into" that BPF code — a
    kernel-resident, attacker-authored payload — the exploit performs reads and
    writes using genuine kernel-mode instructions that UAO does not block,
    yielding arbitrary kernel R/W without ever touching `addr_limit`. This is the
    BPF-JIT-as-payload idea also seen in
    [bpf-jit-spray](bpf-jit-spray.md) / [ebpf-jit-spray](ebpf-jit-spray.md),
    here used as the *post-hijack* code target rather than a sprayed landing pad.

## Walkthrough

The research (Xingyu Jin & Richard Neal, Google Android Security; HITB SecConf
2021) demonstrated the chain on a Xiaomi Mi 9 running Android Pie.

Step 1 — open the control device and learn the command grammar:

```c
int fd = open("/dev/xt_qtaguid", O_RDONLY);
// ctrl commands are written as text, e.g. "t <sock_fd> <tag> <uid>" (tag)
//                                          "u <sock_fd>"           (untag)
```

Step 2 — trigger the UAF by racing tag/untag on the same socket from multiple
threads so the missing-spinlock window frees `uid_tag_data` while a `tag_ref`
still references it:

```c
// thread A: repeatedly tag the socket   -> ctrl_cmd_tag (incomplete locking)
write(fd, tag_cmd, len);
// thread B: repeatedly untag/delete     -> frees uid_tag_data
write(fd, untag_cmd, len);
// race -> dangling tag_ref_entry -> use-after-free on the freed uid_tag_data
```

Step 3 — reclaim the freed object with a controlled allocation of the same
kmalloc size, planting a fake structure whose fields steer a later dereference
into attacker-chosen code (heap grooming / spray of a same-size object).

Step 4 — prepare the ret2bpf payload. Load an eBPF program; the kernel BPF JIT
emits it as native code in an executable kernel page. The program body is the
read/write engine the exploit will run in kernel context:

```c
struct bpf_insn prog[] = { /* attacker-authored R/W gadget body */ };
int prog_fd = bpf(BPF_PROG_LOAD, &attr, sizeof(attr));   // JIT -> kernel exec page
```

Step 5 — drive the dangling reference to hijack control flow into the JIT'd BPF
code (ret2bpf). Because the payload executes as real kernel instructions, UAO is
irrelevant and the program reads/writes arbitrary kernel memory:

```text
UAF dereference -> hijacked indirect transfer -> JIT'd eBPF program
-> arbitrary kernel read/write (UAO-immune)
```

Step 6 — escalate. With kernel R/W, overwrite the current task's credentials to
UID 0 and clear SELinux enforcement, then verify:

```text
# id
uid=0(root) ...  context: ... (permissive)
```

??? example "Why UAO breaks addr_limit but not ret2bpf"
    Pre-UAO, `get_fs()/set_fs()` and `addr_limit` gate every `copy_to_user` /
    `copy_from_user`: forge `addr_limit = KERNEL_DS` and a usercopy will happily
    read kernel memory into your buffer. `CONFIG_ARM64_UAO` rewrites those
    usercopy paths to unprivileged-load/store (`LDTR`/`STTR`) instructions whose
    access is decided by the *page-table* permission bits for the supplied
    address, ignoring the software `addr_limit`. So a forged `addr_limit` buys
    nothing. ret2bpf does not rely on usercopy semantics at all — it executes an
    attacker-written program *as kernel code*, where ordinary kernel loads and
    stores already have kernel privilege, so the UAO transformation never
    applies.

## Detection

- **SELinux / seccomp**: restricting unprivileged `bpf()` (e.g. denying
  `BPF_PROG_LOAD` to apps) removes the ret2bpf payload primitive.
- **KASAN** test kernels flag the `uid_tag_data` use-after-free directly.
- Racing bursts of tag/untag writes to `/dev/xt_qtaguid` from one app is an
  exploit-shaped access pattern; the device is privileged on modern Android.

## Mitigation

- Apply the Android Security Bulletin fix for CVE-2021-0399 (correct spinlock
  acquisition in `ctrl_cmd_tag`); newer Android replaced `xt_qtaguid` with eBPF
  traffic monitoring entirely.
- **Unprivileged BPF disabled** (`kernel.unprivileged_bpf_disabled=1`) and
  SELinux denial of `bpf()` to app domains break ret2bpf.
- BPF JIT hardening (`net.core.bpf_jit_harden`, constant blinding) and
  `CONFIG_BPF_JIT_ALWAYS_ON=n` choices reduce JIT-payload controllability.
- Generic UAF hardening (slab freelist randomization, `init_on_free`,
  hardened usercopy) raises the cost of the reclaim step.

## References

- [NVD — CVE-2021-0399 (qtaguid_untag use-after-free, CWE-416)](https://nvd.nist.gov/vuln/detail/CVE-2021-0399)
- [HITB SecConf 2021 — The Art of Exploiting UAF by Ret2bpf in Android Kernel (Xingyu Jin & Richard Neal)](https://i.blackhat.com/EU-21/Wednesday/EU-21-Jin-The-Art-of-Exploiting-UAF-by-Ret2bpf-in-Android-Kernel-wp.pdf)
- [chromium-os-checkins — qtaguid: Fix the UAF problem with tag_ref_tree](https://groups.google.com/a/chromium.org/g/chromium-os-checkins/c/3Ezujjx3UMs/m/vOMs_-7TAwAJ)
