# Bastion Config Labs

**In LAB-001 your own AI agent does the work and you approve with a YubiKey.** It deploys
Bastion Config in your AWS account, guides you through an approved, read-only PostgreSQL
session, collects the evidence and removes what it created.

```bash
git clone https://github.com/fromkos-com/bastion-config-labs
cd bastion-config-labs/labs/jit-postgresql
claude
```

Then give the agent this prompt:

> Start LAB-001 and guide me through a Bastion Config JIT session. I have at least two physical YubiKeys compatible with Bastion.

## You need two things

1. **A subscription to [Bastion Config on AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-aca6em34k2q4s)**, in the AWS account you will use. The software is free for the first 30 days, for one instance, so you have 30 days to try the labs.
2. **Two physical YubiKeys. Two are enough.** For example, two of the model "YubiKey 5C NFC" (USB-C) or "YubiKey 5 NFC" (USB-A). Keys of another make are refused.

Each lab's page lists what it uses in your AWS account and on your computer. In LAB-001 the agent checks most of that for you.

AWS bills you for the servers, disks and load balancer a lab creates, from the first hour. The hourly software fee starts when the 30 days end, unless you cancel the subscription before then.

Bastion Config itself is not in this repository. It runs in your own AWS account from that
subscription.

## Labs

| Lab | Who runs it | Time | What it shows |
|---|---|---|---|
| LAB-001: [`labs/jit-postgresql`](labs/jit-postgresql) | Your AI agent; you decide and touch the keys | About 1 hour 20 minutes | A short, approved, read-only database session |
| LAB-002: [`labs/lambda-postgresql`](labs/lambda-postgresql) | You, by a written guide | Not timed yet | A Lambda, in TypeScript or Rust, deployed from GitHub Actions and connected to PostgreSQL with a certificate and no password |

## Shared parts

Application clients, Terraform modules and GitHub Actions steps you can read, copy and reuse.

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
