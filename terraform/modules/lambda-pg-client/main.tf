# One application Lambda that connects to a PostgreSQL Bastion Config built, with a
# certificate and no password.
#
#   GitHub Actions ── plan ──▶ Bastion Config ── a domain admin approves ──▶ apply
#                                 │
#        this function's role ────┴──▶ its certificate ──▶ PostgreSQL (mTLS)
#
# No secret is in this configuration, its state or the function's environment.
# The function proves its AWS role to Bastion Config when it starts; the approved run
# is what lets that role collect the certificate.
#
# One module call = one application, with its own role and its own enrollment.

terraform {
  required_version = ">= 1.7"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

data "aws_partition" "current" {}

data "aws_subnet" "app" {
  id = var.subnet_ids[0]
}

# The host Bastion Config built carries its domain's id as a tag. The plural data
# source answers "none" instead of failing, so a destroy still plans after the
# database is gone.
data "aws_instances" "pg" {
  filter {
    name   = "tag:bastion-domain"
    values = [var.bastion.domain]
  }
  filter {
    name   = "vpc-id"
    values = [data.aws_subnet.app.vpc_id]
  }
  instance_state_names = ["pending", "running", "stopping", "stopped"]
}

locals {
  # deploy-policy.json lets a deployment change only security groups with this
  # Stack tag, so the caller's tags cannot replace it.
  tags = merge(var.tags, {
    Stack       = "aws-pg-client-lambda"
    Environment = var.environment
    ManagedBy   = "terraform"
  })

  found_hosts = data.aws_instances.pg.private_ips
  # None (one() answers null) and several (one() fails) both end as "".
  pg_host = var.pg_host != "" ? var.pg_host : try(coalesce(one(local.found_hosts)), "")

  # A managed runtime starts the sidecar through Lambda's wrapper hook; a
  # custom runtime's own `bootstrap` starts it.
  custom_runtime = startswith(var.runtime, "provided.")
  wrapper        = local.custom_runtime ? {} : { AWS_LAMBDA_EXEC_WRAPPER = "/var/task/rp-wrapper" }
}

# PostgreSQL admits its VPC and asks every connection for a certificate, so the
# function needs no rule on the database's side.
resource "aws_security_group" "app" {
  name_prefix = "${var.function_name}-"
  description = "Bastion Config PG client: ${var.function_name}"
  vpc_id      = data.aws_subnet.app.vpc_id
  tags        = merge(local.tags, { Name = var.function_name })
  lifecycle { create_before_destroy = true }
}

resource "aws_vpc_security_group_egress_rule" "app_all" {
  security_group_id = aws_security_group.app.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
  description       = "PostgreSQL in the VPC, Bastion Config outside it"
  tags              = local.tags
}

# This role IS the application's identity: whoever runs code under it gets the
# certificate. Its name is fixed because the deploy policy in Bastion Config names it.
resource "aws_iam_role" "app" {
  name = var.function_name
  tags = local.tags
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "vpc" {
  role       = aws_iam_role.app.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/aws/lambda/${var.function_name}"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_lambda_function" "app" {
  depends_on       = [aws_iam_role_policy_attachment.vpc, aws_cloudwatch_log_group.app]
  function_name    = var.function_name
  role             = aws_iam_role.app.arn
  runtime          = var.runtime
  handler          = local.custom_runtime ? "bootstrap" : "index.handler"
  filename         = var.package_path
  source_code_hash = fileexists(var.package_path) ? filebase64sha256(var.package_path) : null
  timeout          = var.timeout_seconds
  memory_size      = var.memory_mb
  tags             = local.tags

  vpc_config {
    subnet_ids         = var.subnet_ids
    security_group_ids = [aws_security_group.app.id]
  }

  environment {
    variables = merge({
      BASTION_DELIVERY_URL  = var.bastion.delivery_url
      BASTION_DOMAIN_UUID   = var.bastion.domain
      BASTION_ENROLLMENT_ID = var.bastion.enrollment
      PG_TARGET             = var.bastion.pg_target
      BASTION_STATE_DIR     = "/tmp/bastion-pg"
      PG_CERT_DIR           = "/tmp/bastion-pg/certs"
      PG_HOST               = local.pg_host
      PG_DATABASE           = var.database
    }, local.wrapper, var.extra_environment)
  }

  lifecycle {
    precondition {
      condition     = fileexists(var.package_path)
      error_message = "There is no package at ${var.package_path}. Build it first with clients/lambda-postgresql/build.sh."
    }
    precondition {
      condition     = local.pg_host != ""
      error_message = "Found ${length(local.found_hosts)} PostgreSQL hosts of Bastion Config domain ${var.bastion.domain} in VPC ${data.aws_subnet.app.vpc_id}, and exactly one is needed. Choose subnets in the database's VPC, or set pg_host to its private address."
    }
  }
}
