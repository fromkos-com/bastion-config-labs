# Module: github-runner

GitHub Actions runners inside the VPC of your Bastion Config. Each takes one job, ends
and is replaced. Nothing reaches a runner from outside, and its role reads only
the GitHub token that registers it.

[`labs/lambda-postgresql/runner`](../../../labs/lambda-postgresql/runner) is a
complete call of this module.

Register these runners in a **private** repository, or in an organisation's
runner group that no public repository can use.
