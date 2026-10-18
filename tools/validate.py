#!/usr/bin/env python3
"""Validate every KB entry against the DICTIONARYlowlevel entry schema.

Checks, per meta/<category>/<slug>.yaml:
  - parses to a mapping with the required fields and correct types
  - slug is lower kebab-case and equals the filename stem
  - category equals the parent directory name
  - every source has a title and an http(s) URL
  - see_also / prerequisites / alias_of resolve to entries that exist in the repo
  - a docs/<category>/<slug>.md companion exists and opens with an H1

Exits non-zero (and prints every problem) if anything fails, so CI blocks a
bad entry from merging. Pure stdlib + PyYAML.
"""
from __future__ import annotations
import os, re, sys
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
META = os.path.join(ROOT, "meta")
DOCS = os.path.join(ROOT, "docs")

CATEGORIES = {"mitigation", "etymology", "arch", "hypervisor", "kernel",
              "primitive", "sidechannel"}
STATUSES = {"verified", "draft", "unverified", "deprecated"}
REQUIRED = ("title", "slug", "category", "summary", "prerequisites",
            "see_also", "sources", "status")
OPTIONAL = {"platform", "alias_of", "note", "disclaimer"}
SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def load_index():
    slugs = set()
    for cat in os.listdir(META):
        d = os.path.join(META, cat)
        if not os.path.isdir(d):
            continue
        for fn in os.listdir(d):
            if fn.endswith(".yaml"):
                slugs.add(fn[:-5])
    return slugs


def validate():
    errors: list[str] = []
    index = load_index()
    count = 0

    for cat in sorted(os.listdir(META)):
        cdir = os.path.join(META, cat)
        if not os.path.isdir(cdir):
            continue
        if cat not in CATEGORIES:
            errors.append(f"meta/{cat}: unknown category directory")
        for fn in sorted(os.listdir(cdir)):
            if not fn.endswith(".yaml"):
                continue
            count += 1
            path = f"meta/{cat}/{fn}"
            stem = fn[:-5]
            try:
                with open(os.path.join(cdir, fn), encoding="utf-8") as fh:
                    m = yaml.safe_load(fh)
            except Exception as e:  # noqa: BLE001
                errors.append(f"{path}: YAML parse error: {e}")
                continue
            if not isinstance(m, dict):
                errors.append(f"{path}: top level is not a mapping")
                continue

            for k in REQUIRED:
                if k not in m:
                    errors.append(f"{path}: missing required field '{k}'")
            for k in m:
                if k not in REQUIRED and k not in OPTIONAL:
                    errors.append(f"{path}: unknown field '{k}'")

            slug = m.get("slug")
            if slug != stem:
                errors.append(f"{path}: slug '{slug}' != filename stem '{stem}'")
            if isinstance(slug, str) and not SLUG_RE.match(slug):
                errors.append(f"{path}: slug '{slug}' is not lower kebab-case")
            if m.get("category") != cat:
                errors.append(f"{path}: category '{m.get('category')}' != dir '{cat}'")
            if not (isinstance(m.get("title"), str) and m["title"].strip()):
                errors.append(f"{path}: title must be a non-empty string")
            if not (isinstance(m.get("summary"), str) and m["summary"].strip()):
                errors.append(f"{path}: summary must be a non-empty string")
            if m.get("status") not in STATUSES:
                errors.append(f"{path}: status '{m.get('status')}' not in {sorted(STATUSES)}")

            for field in ("prerequisites", "see_also"):
                v = m.get(field)
                if v is None or not isinstance(v, list):
                    errors.append(f"{path}: '{field}' must be a list")
                    continue
                for ref in v:
                    if ref not in index:
                        errors.append(f"{path}: {field} -> unknown entry '{ref}'")

            if "alias_of" in m and m["alias_of"] not in index:
                errors.append(f"{path}: alias_of -> unknown entry '{m['alias_of']}'")

            srcs = m.get("sources")
            if not isinstance(srcs, list) or not srcs:
                errors.append(f"{path}: 'sources' must be a non-empty list")
            else:
                for i, s in enumerate(srcs):
                    if not isinstance(s, dict):
                        errors.append(f"{path}: sources[{i}] not a mapping")
                        continue
                    if not (isinstance(s.get("title"), str) and s["title"].strip()):
                        errors.append(f"{path}: sources[{i}] missing title")
                    url = s.get("url", "")
                    if not (isinstance(url, str) and url.startswith(("http://", "https://"))):
                        errors.append(f"{path}: sources[{i}] url not http(s): {url!r}")

            md = os.path.join(DOCS, cat, stem + ".md")
            if not os.path.isfile(md):
                errors.append(f"{path}: companion docs/{cat}/{stem}.md is missing")
            else:
                with open(md, encoding="utf-8") as fh:
                    first = fh.readline()
                if not first.startswith("# "):
                    errors.append(f"docs/{cat}/{stem}.md: must open with an H1 '# '")

    print(f"validated {count} entries across {len(CATEGORIES & set(os.listdir(META)))} categories")
    if errors:
        print(f"\nFAILED with {len(errors)} problem(s):\n")
        for e in errors:
            print("  -", e)
        return 1
    print("OK - all entries valid")
    return 0


if __name__ == "__main__":
    sys.exit(validate())
