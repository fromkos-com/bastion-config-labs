# Bastion Config Labs

Public building blocks for the Bastion Config labs: application clients, Terraform
modules and GitHub Actions steps you can read, copy and reuse.

**Every lab requires at least two physical YubiKey 5 keys; no other make is accepted.**

Bastion Config itself is not here. It runs in your own AWS account from your AWS
Marketplace subscription. AWS resources a lab creates are billed to you.

## Labs

| Lab | What it shows |
|---|---|
| LAB-001: [`labs/jit-postgresql`](labs/jit-postgresql) | Your AI agent deploys Bastion Config and guides you through a short, approved, read-only database session |
| LAB-002: [`labs/lambda-postgresql`](labs/lambda-postgresql) | A Lambda, in TypeScript or Rust, deployed from GitHub Actions and connected to PostgreSQL with a certificate and no password |

## Shared parts

| Path | What | Use it from your own repository |
|---|---|---|
| [`clients/lambda-postgresql`](clients/lambda-postgresql) | The TypeScript and Rust handlers and their package build | Copy the directory |
| [`terraform/modules/lambda-pg-client`](terraform/modules/lambda-pg-client) | The Lambda, its role, log and security group | `source = "github.com/fromkos-com/bastion-config-labs//terraform/modules/lambda-pg-client?ref=<commit>"` |
| [`terraform/modules/github-runner`](terraform/modules/github-runner) | Single-job GitHub runners in your VPC | `source = "github.com/fromkos-com/bastion-config-labs//terraform/modules/github-runner?ref=<commit>"` |
| [`actions/bastion-deploy`](actions/bastion-deploy) | Opens a Bastion Config deploy run for a job | `uses: fromkos-com/bastion-config-labs/actions/bastion-deploy@<commit>` |

Pin a full commit SHA, so that a change here reaches you only when you choose it.

## Rules for everything here

- Fresh, synthetic deployments only. Do not point a lab at a production database.
- Run LAB-002 from a **private** copy of this repository. Its workflow uses a
  self-hosted runner inside your VPC, and on a public repository a stranger's
  pull request could run code there.
- Adding a lab or a client: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache License 2.0](LICENSE). It covers the files in this repository only, not
the Bastion Config product, its agent image or its name; see [NOTICE](NOTICE).
