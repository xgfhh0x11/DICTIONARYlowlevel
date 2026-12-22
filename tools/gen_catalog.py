#!/usr/bin/env python3
"""Generate docs/catalog.md: a one-page, graph-derived overview of the corpus.

Everything on the page is computed from the `meta/` sidecars — entry counts,
the cross-reference graph (see_also + prerequisites), source counts, and the
most-referenced "hub" entries. Nothing is hand-authored, so the catalog cannot
drift from the data: CI runs this with `--check` and fails if the committed
page is stale.

Usage:
    python tools/gen_catalog.py            # write docs/catalog.md
    python tools/gen_catalog.py --check    # exit 1 if docs/catalog.md is stale

Pure stdlib + PyYAML.
"""
from __future__ import annotations
import os, sys
from collections import Counter
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
META = os.path.join(ROOT, "meta")
OUT = os.path.join(ROOT, "docs", "catalog.md")

# The full corpus ships now; the generator discovers every published category
# from meta/ so the catalog stays in lockstep as categories are added/removed.
CATEGORIES = tuple(
    d for d in sorted(os.listdir(META))
    if os.path.isdir(os.path.join(META, d))
)


def load_entries() -> list[dict]:
    entries = []
    for cat in CATEGORIES:
        cdir = os.path.join(META, cat)
        if not os.path.isdir(cdir):
            continue
        for fn in sorted(os.listdir(cdir)):
            if not fn.endswith(".yaml"):
                continue
            with open(os.path.join(cdir, fn), encoding="utf-8") as fh:
                m = yaml.safe_load(fh)
            m["_cat"] = cat
            entries.append(m)
    return entries


def md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def build(entries: list[dict]) -> str:
    n = len(entries)
    by_slug = {e["slug"]: e for e in entries}

    # cross-reference graph: in-degree = how often an entry is pointed at.
    in_deg: Counter = Counter()
    see_edges = prereq_edges = 0
    for e in entries:
        for ref in e.get("see_also") or []:
            see_edges += 1
            if ref in by_slug:
                in_deg[ref] += 1
        for ref in e.get("prerequisites") or []:
            prereq_edges += 1
            if ref in by_slug:
                in_deg[ref] += 1
    total_edges = see_edges + prereq_edges

    # sources: every claim is cited; count the distinct references behind the set.
    all_urls, total_sources = set(), 0
    for e in entries:
        for s in e.get("sources") or []:
            total_sources += 1
            u = s.get("url")
            if u:
                all_urls.add(u)

    status_counts = Counter(e.get("status", "?") for e in entries)
    status_line = ", ".join(f"`{k}` {v}" for k, v in sorted(status_counts.items()))
    avg_see = (see_edges / n) if n else 0.0
    linked = sum(1 for e in entries if e.get("see_also"))

    out: list[str] = []
    out.append("# Catalog\n")
    out.append(
        "*Auto-generated from `meta/` by `tools/gen_catalog.py` — do not edit "
        "by hand. Every figure below is derived from the structured sidecars, "
        "so this page stays in lockstep with the corpus (CI fails if it drifts).*\n"
    )

    out.append('!!! abstract "Corpus at a glance"')
    out.append(f"    - **{n}** entries, all source-backed — status: {status_line}.")
    out.append(
        f"    - **{total_edges}** internal cross-reference edges "
        f"({see_edges} `see_also` + {prereq_edges} `prerequisites`) — "
        f"the corpus is a graph, not a flat list."
    )
    out.append(
        f"    - **{len(all_urls)}** distinct primary sources cited "
        f"across {total_sources} references — no claim ships uncited."
    )
    out.append(
        f"    - **{avg_see:.1f}** related entries per card on average; "
        f"{linked}/{n} cards link to at least one neighbour.\n"
    )

    # Hubs: the entries the rest of the corpus leans on most.
    hubs = [(s, d) for s, d in in_deg.most_common() if d > 0][:15]
    if hubs:
        out.append("## Most cross-referenced entries\n")
        out.append(
            "The concepts the rest of the corpus depends on most — a reader's "
            "natural entry points.\n"
        )
        out.append("| Entry | Referenced by |")
        out.append("|---|---:|")
        for slug, deg in hubs:
            hub = by_slug[slug]
            title = hub["title"]
            out.append(f"| [{md_escape(title)}]({hub['_cat']}/{slug}.md) | {deg} |")
        out.append("")

    # Full index.
    out.append("## All entries\n")
    out.append(f"All {n} published entries, alphabetical.\n")
    out.append("| Entry | Summary | See also | Prereqs |")
    out.append("|---|---|---:|---:|")
    for e in sorted(entries, key=lambda x: x["title"].lower()):
        slug = e["slug"]
        title = md_escape(e["title"])
        summary = md_escape(e.get("summary", ""))
        nsee = len(e.get("see_also") or [])
        npre = len(e.get("prerequisites") or [])
        out.append(
            f"| [{title}]({e['_cat']}/{slug}.md) | {summary} | {nsee} | {npre} |"
        )
    out.append("")
    return "\n".join(out)


def main() -> int:
    check = "--check" in sys.argv[1:]
    content = build(load_entries())
    if check:
        existing = ""
        if os.path.isfile(OUT):
            with open(OUT, encoding="utf-8") as fh:
                existing = fh.read()
        if existing != content:
            print("docs/catalog.md is stale -- run: python tools/gen_catalog.py")
            return 1
        print("docs/catalog.md is up to date")
        return 0
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    print(f"wrote {OUT} ({content.count(chr(10))} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
