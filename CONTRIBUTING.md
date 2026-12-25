# Adding to this repository

Only the maintainer changes this repository. You may fork it under the license;
to report a problem or suggest a change, open an issue.

Everything here is public for good: a pushed commit can be copied before it is
removed.

## Where things go

| Path | Holds |
|---|---|
| `labs/<name>/` | One lab: its README, its Terraform roots, its workflow and its sample data |
| `clients/<name>/<language>/` | An application a lab deploys, one directory per language |
| `terraform/modules/<name>/` | Terraform more than one lab or reader can call, with `terraform test` |
| `actions/<name>/` | A composite GitHub Action |

A lab calls shared parts by relative path. A new Terraform directory or client
language also gets a line in `.github/workflows/check.yml`, and a new job a place
in the `needs` of its `checks` job. A new lab gets a line in `README.md`.

## What never goes in

- Bastion Config's source, internal protocols, test licenses, test key helpers or
  private endpoints
- Real AWS account, VPC, subnet or security group ids, host names, domain or
  enrollment ids; use the placeholders of the existing examples
- `terraform.tfvars`, Terraform state, certificates, keys, tokens, built packages
- Internal work item numbers and links to internal documents
- Actions named by a tag: pin the full commit SHA, with the version in a comment
- History copied from a private repository: bring the files, not the commits

## Before a push

```bash
python3 tools/check_public.py
```

CI runs the same check, but by then the commit is already public. A person reads
the diff too: a script knows patterns, not secrets.
