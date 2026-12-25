# Lab: a Lambda that reaches PostgreSQL without a password

**This lab requires at least two physical YubiKeys compatible with Bastion Config.**
Each separate administrator may need a key of their own.

A Lambda is deployed from GitHub Actions through Bastion Config. It connects to a
PostgreSQL that Bastion Config built, over mutual TLS. GitHub, the Terraform state and
the function's configuration hold no secret.

```
 GitHub Actions ── plan ──▶ Bastion Config ── a domain admin's key touch ──▶ apply
                               │
   the function's AWS role ────┴──▶ its certificate ──▶ PostgreSQL
```

| Path | What |
|---|---|
| `terraform/` | The Lambda: one call of `lambda-pg-client` |
| `workflow.yml` | plan, approval, apply |
| `runner/` | One single-job GitHub runner in your VPC |
| `migration/` | The example schema, uploaded by hand; no workflow reads it |

## You need

- Bastion Config running in your AWS account from your Marketplace subscription, with
  private subnets that have a NAT gateway
- The AWS CLI, Terraform 1.7 or later, Docker and `zip`
- A private S3 bucket for the runner's download
- **A private copy of this repository.** Do not run the lab from a public one:

  ```bash
  git clone https://github.com/fromkos-com/bastion-config-labs my-bastion-lab
  cd my-bastion-lab
  git remote set-url origin <your empty private repository>
  mkdir -p .github/workflows
  cp labs/lambda-postgresql/workflow.yml .github/workflows/deploy.yml
  ```

In that repository's settings create the environment `dev` with two variables:
`BASTION_URL`, the address of the Bastion Config instance as the runner reaches it, and
`BASTION_CA`, the SHA-256 fingerprint of its installation root. Neither is a
secret.

## 1. PostgreSQL

| Who | Does |
|---|---|
| Domain admin | Creates the domain with a DN (the host's name, for example `orders.example.internal`), adds the PG deployment record, sets the label, creates the security admin |
| Security admin | Creates the key admin; **Deploy > Link an AWS account**, **Download template** |
| AWS admin | Makes an IAM policy from `terraform/modules/lambda-pg-client/deploy-policy.json`, with `ACCOUNT_ID`, `FUNCTION_NAME` (`orders-api`) and `VPC_ID` (the database's VPC) filled in. Deploys the downloaded template with `DeployPolicyArns` = `ReadOnlyAccess` and that policy |
| Key admin | Issues the SERVER certificate; the domain admin installs it |
| Security admin | **Paste outputs**, **Check** |
| Domain admin | **Deploy runs**: activates the account, **Create PostgreSQL deployment** named `orders` in your private subnet, reads the change, touches the key |

When the row reads ATTACHED, create a DNS A record in a private zone of the VPC:
the domain's DN to the host's private address.

## 2. Schema and client

```bash
cd labs/lambda-postgresql/migration && zip -r changelog.zip changelog
```

1. Key admin: PG deployments > Database roles: registers `liquibase_admin` as
   the schema owner.
2. Domain admin: Migration Mode: database `orders`, `changelog.zip`. It makes
   `shop.orders` and grants `db_admin` select, insert and update.
3. Key admin: a CLIENT certificate with DB user `db_admin`; the domain admin
   installs it.
4. Key admin: an enrollment for `db_admin`, then **Allow AWS role**
   (`orders-api`), then **Copy deploy settings**.
5. Copy `terraform/terraform.tfvars.example` to `terraform.tfvars`, put your
   subnet and the copied block in it, commit and push.

## 3. Runner and pipeline

1. Make a GitHub fine-grained token for your private repository only, with
   Administration: read and write, for 7 days. Store it:

   ```bash
   read -rs GITHUB_TOKEN_VALUE
   aws ssm put-parameter --name /bastion-lab/github-runner-token --type SecureString --value "$GITHUB_TOKEN_VALUE"
   unset GITHUB_TOKEN_VALUE
   ```

2. Copy `runner/terraform.tfvars.example` to `terraform.tfvars`, fill it in, then:

   ```bash
   AWS_REGION=us-east-1 BUCKET=<your private bucket> runner/up.sh
   ```

3. Security admin: **Deploy > Add a pipeline** (your repository, workflow
   `.github/workflows/deploy.yml`, branch `main`, environment `dev`), then
   **Add a deploy policy**: the AWS account, the client `db_admin`, the AWS role
   `orders-api`.

## 4. Deploy and check

Actions > deploy > Run workflow. The first run waits for a domain admin to
activate the pipeline; each run then waits for the approval of its plan.

```bash
aws lambda invoke --function-name orders-api /dev/stdout
```

`"ok": true` and `"ssl": true` come from `pg_stat_ssl`, PostgreSQL's own account
of the connection; `client_serial` is the certificate it saw.

For the Rust client change `typescript` to `rust` in the workflow's package job
and set `runtime = "provided.al2023"` in `terraform.tfvars`.

## 5. Remove

1. Run the workflow with `destroy`. It can take several minutes: AWS frees the
   function's network interfaces late.
2. `AWS_REGION=us-east-1 BUCKET=<your private bucket> runner/down.sh`
3. Delete the GitHub token, and the PostgreSQL deployment in Bastion Config.
