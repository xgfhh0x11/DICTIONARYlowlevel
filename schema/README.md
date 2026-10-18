# Entry schema

Every technique is a pair of files that share a slug:

```
docs/<category>/<slug>.md      # the prose entry (rendered by MkDocs)
meta/<category>/<slug>.yaml    # the structured metadata sidecar
```

`entry.schema.json` (JSON Schema 2020-12) is the authority for the sidecar.
`tools/validate.py` enforces it plus the cross-file invariants a plain schema
cannot express (slug == filename, category == directory, cross-references
resolve, a companion `.md` exists and opens with an H1). CI runs the validator
on every push and pull request.

## Fields

| Field           | Req | Type            | Meaning |
|-----------------|-----|-----------------|---------|
| `title`         | yes | string          | Human-readable title; matches the docs H1. |
| `slug`          | yes | kebab-case str  | Identifier; equals the filename stem. |
| `category`      | yes | enum            | Top-level grouping; equals the parent directory. |
| `summary`       | yes | string          | One- or two-sentence precis. |
| `prerequisites` | yes | list of slugs   | What to read first. Each must resolve in-repo. |
| `see_also`      | yes | list of slugs   | Related entries. Each must resolve in-repo. |
| `sources`       | yes | list of {title,url} | Primary references; at least one. URLs are http(s). |
| `status`        | yes | enum            | `verified` / `draft` / `unverified` / `deprecated`. |
| `platform`      | no  | string          | e.g. `linux`, `windows`, `apple`, `arm`. |
| `alias_of`      | no  | slug            | Marks this entry a redirect to a canonical slug. |
| `note`          | no  | string          | Editorial note. |
| `disclaimer`    | no  | string          | Entry-specific disclaimer. |

## Design intent

The sidecar exists so the corpus is a **queryable graph**, not just a pile of
Markdown: `see_also` / `prerequisites` are edges, `sources` make every claim
checkable, and `status` records how far a claim has been verified. The schema +
validator are what keep that graph honest as it grows.

## Validate locally

```bash
pip install pyyaml
python tools/validate.py
```
