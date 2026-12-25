# Module: lambda-pg-client

One Lambda that connects to a PostgreSQL Bastion Config built, with its role, log group
and security group. No secret is in the configuration, the state or the
function's environment: the function's AWS role is its identity.

```hcl
module "orders_api" {
  source = "github.com/fromkos-com/bastion-config-labs//terraform/modules/lambda-pg-client?ref=<commit>"

  function_name = "orders-api"
  subnet_ids    = ["subnet-0123456789abcdef0"]
  database      = "orders"
  package_path  = ".build/app.zip"

  # "Copy deploy settings" from the client's enrollment in Bastion Config.
  bastion = {
    delivery_url = "https://bastion.example.com"
    domain       = "00000000-0000-0000-0000-000000000000"
    enrollment   = "00000000-0000-0000-0000-000000000000"
    pg_target    = "orders.example.internal/db_admin"
  }
}
```

- The subnets are private, in the database's VPC, and reach Bastion Config through a
  NAT gateway.
- `deploy-policy.json` is the IAM policy a deployment of this module needs. Fill
  in `ACCOUNT_ID`, `FUNCTION_NAME` and `VPC_ID`.
- For the Rust client set `runtime = "provided.al2023"`.
- Whoever can run code under the function's role gets its certificate. Use one
  role for one application, and keep `iam:PassRole` on it narrow.
