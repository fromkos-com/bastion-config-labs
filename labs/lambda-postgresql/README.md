# LAB-002: a Lambda that reaches PostgreSQL without a password

**This lab requires two physical YubiKeys. Two are enough to get to know the system.**
For example, two of the model "YubiKey 5C NFC" (USB-C) or "YubiKey 5 NFC" (USB-A).
Keys of another make are refused. In production,
give every administrator a key of their own.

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

- Bastion Config 0.2.566, running in your AWS account from your
  [AWS Marketplace subscription](https://aws.amazon.com/marketplace/pp/prodview-aca6em34k2q4s)
  (the software is free for the first 30 days, for one instance; AWS bills its resources), with private subnets that have a NAT gateway and the stack parameter
  `PostgresDeployments` set to `On` (it is `Off` by default)
- A private Route 53 hosted zone associated with the VPC, for the database host's name
- Two domain admins, each with a registered security key: one cannot delete the
  PostgreSQL deployment alone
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

In that repository's settings create the environment `dev` and protect the branch
`main`: Bastion Config refuses a run from an unprotected branch. GitHub protects branches of a
private repository only on a paid plan.

## 1. PostgreSQL

| Who | Does |
|---|---|
| Domain admin | Creates the domain with a DN (the host's name, for example `orders.example.internal`), adds the PG deployment record, sets the label, creates the security admin |
| Security admin | Creates the key admin; **Deploy > Link an AWS account**, **Download template** |
| AWS admin | Makes an IAM policy from `terraform/modules/lambda-pg-client/deploy-policy.json`, with `ACCOUNT_ID`, `FUNCTION_NAME` (`orders-api`) and `VPC_ID` (the database's VPC) filled in. Deploys the downloaded template with `DeployPolicyArns` = `ReadOnlyAccess` and that policy, and `HostedZoneId` = the ID of your private hosted zone |
| Key admin | Issues the SERVER certificate; the domain admin installs it |
| Security admin | **Paste outputs**, **Check** |
| Domain admin | **Deploy runs**: activates the account, **Create PostgreSQL deployment** named `orders` in your private subnet, reads the change, touches the key |

Bastion Config makes the host's DNS record by itself when the domain's DN is inside that
zone (`orders.example.internal` in the zone `example.internal`). Otherwise it tells you
which A record to create. Go on when the row reads ATTACHED.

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

3. Security admin: **Deploy > Add a pipeline**, one form: your repository, workflow
   `.github/workflows/deploy.yml`, branch `main`, environment `dev`; the linked AWS
   account, the client `db_admin` and the AWS role `orders-api`. Leave DESTROY
   unticked: you allow it when you remove the lab.
4. On the pipeline's row press **Copy GitHub variables** and set both in the GitHub
   environment `dev`. Keep `BASTION_CA`. Change `BASTION_URL` to the instance itself, not a
   load balancer: `https://<the instance's private name or address>:8443`. Neither is a secret.

## 4. Deploy and check

Actions > deploy > Run workflow. The first run waits for a domain admin to
activate the pipeline; each run then waits for the approval of its plan.

Read the notice above **Approve**, if there is one: it says when the plan makes no AWS
role named `orders-api`. Then one of the names is misspelt; correct it and run again.

```bash
aws lambda invoke --function-name orders-api /dev/stdout
```

`"ok": true` and `"ssl": true` come from `pg_stat_ssl`, PostgreSQL's own account
of the connection; `client_serial` is the certificate it saw.

For the Rust client change `typescript` to `rust` in the workflow's package job
and set `runtime = "provided.al2023"` in `terraform.tfvars`.

## 5. Remove

Keep this order: the function's removal still needs the policy and the account link.

1. Security admin: **Deploy > Deploy policies**, **Edit**, tick **DESTROY**, **Save**.
2. Run the workflow with `destroy`; a domain admin approves that plan too. Wait until
   the workflow is green. It can take more than 20 minutes: AWS frees the function's
   network interface late.
3. `AWS_REGION=us-east-1 BUCKET=<your private bucket> runner/down.sh`
4. Delete the PostgreSQL deployment in Bastion Config: one domain admin asks for it,
   and another approves it with a security key, so the domain needs two domain admins.
   Choose to delete the data too: by default the data volume and the backups stay in
   your AWS account and are billed. Wait until the row says it is deleted.
5. Security admin: disables the deploy policy, then deletes the account link. The AWS
   admin then deletes the link's stack and the IAM policy.
6. Delete the GitHub token.
