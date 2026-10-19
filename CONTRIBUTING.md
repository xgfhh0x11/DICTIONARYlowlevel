# Contributing

This is the public **defensive sample** of DICTIONARYlowlevel. Contributions here
are welcome for the published (defense) scope: hardening, mitigation, and
detection techniques. Offensive primitives, mitigation *bypasses*, and
exploitation case studies are out of scope for this repository by design — see
the [README](README.md#scope) for where that line is drawn.

## The shape of an entry

Every technique is **two files that share a slug**:

```
docs/mitigation/<slug>.md      # the prose card
meta/mitigation/<slug>.yaml    # the structured metadata sidecar
```

The `.md` is what readers see; the `.yaml` is what makes the corpus a queryable
graph. Both are required, and the validator checks they agree.

### 1. The prose card (`docs/`)

Open with an H1 that matches the sidecar `title`, then follow the house sections:

- **Mechanism** — what the defense is and *why it works*, down to the invariant
  it enforces. Explain the precondition it removes, not just the feature name.
- **Walkthrough** — how to observe or configure it on a real system (commands,
  flags, `/proc` knobs, register bits).
- **Mitigation / Detection** — what it actually buys, and — honestly — its
  residual risk and known bypasses *stated as limitations*, not as how-tos.
- **References** — the primary sources behind every claim.

### 2. The sidecar (`meta/`)

See [`schema/README.md`](schema/README.md) for the full field reference and
[`schema/entry.schema.json`](schema/entry.schema.json) for the formal schema.
The short version:

```yaml
title: Human Readable Title        # matches the docs H1
slug: human-readable-title         # == the filename stem, lower kebab-case
category: mitigation               # == the parent directory
summary: One or two sentences.
prerequisites: []                  # slugs to read first (must resolve in-repo)
see_also: [related-slug]           # related slugs (must resolve in-repo)
sources:                           # at least one; every URL is http(s)
  - title: Primary source
    url: https://example.org/doc
status: verified                   # verified | draft | unverified | deprecated
```

## House rules (what the validator and CI enforce)

1. **Every claim is source-backed.** No entry ships without at least one cited
   primary reference (vendor docs, papers, advisories).
2. **`status` is honest.** `verified` means it was cross-checked against its
   sources. If you have not done that, use `draft` or `unverified` — the
   validator accepts them; a reviewer trusts them.
3. **Cross-references resolve.** Every `see_also` / `prerequisites` slug must
   name an entry that exists in this repo.
4. **The slug is the identity.** `slug` == filename stem == the `docs/` and
   `meta/` basenames; `category` == the directory.
5. **No weaponization.** Describe residual risk and bypasses as limitations of
   the defense, never as a runnable offensive recipe.

## Before you open a PR

```bash
pip install -r requirements.txt
python tools/validate.py        # schema + cross-file invariants
python tools/gen_catalog.py     # regenerate docs/catalog.md if you added/edited entries
mkdocs serve                    # preview at http://127.0.0.1:8000
```

CI runs the same validator, re-checks that `docs/catalog.md` is in sync
(`gen_catalog.py --check`), and builds the site. If `validate.py` passes locally
and you regenerated the catalog, CI will be green.
