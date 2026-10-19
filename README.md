# DICTIONARYlowlevel

[![validate](https://github.com/xgfhh0x11/DICTIONARYlowlevel/actions/workflows/validate.yml/badge.svg)](https://github.com/xgfhh0x11/DICTIONARYlowlevel/actions/workflows/validate.yml)
[![pages](https://github.com/xgfhh0x11/DICTIONARYlowlevel/actions/workflows/pages.yml/badge.svg)](https://xgfhh0x11.github.io/DICTIONARYlowlevel/)
[![entries](https://img.shields.io/badge/entries-150-indigo)](https://xgfhh0x11.github.io/DICTIONARYlowlevel/catalog/)
[![license CC BY 4.0](https://img.shields.io/badge/content-CC%20BY%204.0-blue)](LICENSE)

**ð Live site: <https://xgfhh0x11.github.io/DICTIONARYlowlevel/>** Â· [Full catalog](https://xgfhh0x11.github.io/DICTIONARYlowlevel/catalog/)

A source-backed encyclopedia of low-level security techniques â each entry a
short, cross-referenced, cited card over kernel, hypervisor, microarchitecture,
and firmware security.

This repository is the **public defensive sample**: it ships the framework (the
entry schema, a validating CI, and the MkDocs site) together with the full
**defense** half of the corpus. The complete corpus â which also contains
offensive primitives, exploitation case studies, and bypass techniques â is
maintained separately and is access-gated. Nothing here is a weaponized how-to.

- **In this repo:** 150 hardening / mitigation / detection entries, plus the
  schema + validator + CI that keep the whole corpus honest.
- **Deliberately not here:** entries whose subject is an attack, a mitigation
  *bypass*, a spraying/leak primitive, or a firmware implant. 61 such entries
  were screened out of the mitigation set for this public sample, and the
  offensive categories (`primitive`, `kernel`-exploit, `hypervisor`-escape) are
  not published here at all.

## What an entry looks like

Each technique is two files sharing a slug:

```
docs/mitigation/<slug>.md      # the prose card (Mechanism / Walkthrough /
                               #   Mitigation / Detection / References)
meta/mitigation/<slug>.yaml    # structured metadata (the schema sidecar)
```

The sidecar turns the corpus into a **queryable graph**: `see_also` and
`prerequisites` are edges between entries, `sources` make every claim checkable,
and `status` records how far a claim has been verified. See
[`schema/README.md`](schema/README.md) for the field reference and
[`schema/entry.schema.json`](schema/entry.schema.json) for the formal schema.

The [catalog](https://xgfhh0x11.github.io/DICTIONARYlowlevel/catalog/) renders that
graph at a glance — the 623 cross-reference edges, the 274 distinct sources, and
the most-referenced hub entries — all regenerated from the sidecars by
`tools/gen_catalog.py`, which CI re-runs with `--check` so the page can never
drift from the data.

> Cross-references that point into the full (gated) corpus have been removed from
> this sample so every shipped entry is self-contained and every internal link
> resolves.

## Honest-engineering stance

- **Every entry is source-backed.** No claim ships without at least one cited
  primary reference (vendor docs, papers, advisories).
- **Status is explicit.** `verified` means the entry was cross-checked against
  its sources; weaker states (`draft`, `unverified`) say so.
- **The validator is the contract.** `tools/validate.py` enforces the schema
  *and* the cross-file invariants (slug == filename, category == directory,
  every reference resolves, every entry has a companion page). CI runs it on
  every push and pull request, then builds the site.

## Build & validate locally

```bash
pip install -r requirements.txt
python tools/validate.py      # schema + invariant check
python tools/gen_catalog.py   # regenerate docs/catalog.md from meta/
mkdocs serve                  # preview the site at http://127.0.0.1:8000
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the entry shape, the house rules, and
the validator contract. Scope is the published defensive set only.

## License

Content (`docs/`, `meta/`) is licensed under
[CC BY 4.0](LICENSE); the tooling (`tools/`, `schema/`) under the MIT terms noted
in [`LICENSE`](LICENSE). Attribution: **Utku Erol** (github.com/xgfhh0x11).
