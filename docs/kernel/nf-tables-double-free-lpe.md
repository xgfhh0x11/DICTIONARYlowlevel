# nf_tables double-free LPE (CVE-2024-1086)

> A crafted nf_tables verdict encodes `NF_DROP` with a positive drop error that resembles `NF_ACCEPT`, so `nf_hook_slow()` frees the skb yet tells the caller to keep processing it — a double-free that Notselwyn turned into a 99.4%-reliable root via page flipping.

## Mechanism

!!! note
    A netfilter hook verdict packs both an action and an error code. The invariant is
    that a "drop" verdict can never be reinterpreted as "accept" after the packet has
    been freed. `nft_verdict_init()` allowed positive values to be used as the drop
    error, breaking that invariant.

When `NF_DROP` is issued with such a positive drop error, `nf_hook_slow()` frees the
skb but then returns a value that, after `NF_VERDICT_MASK`, resembles `NF_ACCEPT`. The
caller continues to process the already-freed packet — a double-free.

## Walkthrough

The exploit ("Flipping Pages", Notselwyn) avoids skb-free panics and pivots to a
page-level primitive:

1. Use IPv4 fragment queues to defer freeing so the double-free is controllable rather
   than an immediate panic.
2. Perform **page-level UAF / page flipping**: double-free a page, then drain the
   per-CPU (PCP) page lists to convert buddy page orders so the freed page is
   re-allocated as a **page-table page** — a "Dirty Pagetable"/"Dirty Pagedirectory"
   condition where a PMD/PTE page and a data page alias the same physical page.
3. That alias gives arbitrary kernel read/write from userland.
4. Overwrite `modprobe_path` (or a static usermode-helper path) to get root.

Notselwyn reports 99.4% success on kernelCTF images.

!!! warning
    Affected v5.14 through v6.6, excluding patched stable branches (≥ v5.15.149,
    ≥ v6.1.76, ≥ v6.6.15); patched February 2024. The fix restricts verdict codes so a
    drop cannot masquerade as accept.

??? example "Commit"
    The fix commit `f342de4e2f33e0e39165d8639387aa6c19dff660` is reported by secondary
    aggregators (Wiz/CVE databases); the Notselwyn writeup itself states only that the
    patch was released in Feb 2024.

## Detection

- KASAN double-free / use-after-free in the netfilter hook / skb free path.
- Sudden growth of page-table pages or anomalous IPv4 fragment-queue activity from an
  unprivileged process.

## Mitigation

- Update to a patched stable kernel.
- Disable unprivileged user namespaces; page-flipping hardening (e.g. PCP / buddy
  integrity work) raises the bar on the second-stage primitive.

## References

- [Flipping Pages: an analysis of a new Linux vulnerability in nf_tables (Notselwyn)](https://pwning.tech/nftables/)
- [Notselwyn/CVE-2024-1086 PoC](https://github.com/Notselwyn/CVE-2024-1086)
- [Wiz vulnerability database — CVE-2024-1086](https://www.wiz.io/vulnerability-database/cve/cve-2024-1086)
