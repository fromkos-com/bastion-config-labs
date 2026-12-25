# terraform test: no AWS account, no credentials.
mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_subnet" {
    defaults = { vpc_id = "vpc-1" }
  }
  mock_data "aws_instances" {
    defaults = { private_ips = ["10.0.1.20"] }
  }
}

variables {
  function_name = "orders-api"
  package_path  = "main.tf" # any file that exists
  subnet_ids    = ["subnet-1"]
  bastion = {
    delivery_url = "https://bastion.example.com"
    domain       = "d-1"
    enrollment   = "e-1"
    pg_target    = "pg.example.internal/orders"
  }
}

run "the_role_has_the_name_the_deploy_policy_uses" {
  command = plan
  assert {
    condition     = aws_iam_role.app.name == "orders-api" && output.aws_role == "orders-api"
    error_message = "the role's name must be the function's, exactly"
  }
}

run "the_environment_names_the_certificate_and_holds_no_credential" {
  command = plan
  assert {
    condition = alltrue([
      for name in keys(aws_lambda_function.app.environment[0].variables) : !strcontains(name, "CREDENTIAL")
    ])
    error_message = "a Lambda holds no delivery credential"
  }
  assert {
    condition     = aws_lambda_function.app.environment[0].variables["BASTION_ENROLLMENT_ID"] == "e-1"
    error_message = "the enrollment must reach the function"
  }
  assert {
    condition     = aws_lambda_function.app.environment[0].variables["PG_HOST"] == "10.0.1.20"
    error_message = "the host Bastion Config built must be found by its domain tag"
  }
  assert {
    condition     = aws_lambda_function.app.environment[0].variables["AWS_LAMBDA_EXEC_WRAPPER"] == "/var/task/rp-wrapper"
    error_message = "a managed runtime starts the sidecar through the wrapper"
  }
}

run "a_custom_runtime_starts_the_sidecar_itself" {
  command = plan
  variables {
    runtime = "provided.al2023"
  }
  assert {
    condition = (aws_lambda_function.app.handler == "bootstrap"
    && !contains(keys(aws_lambda_function.app.environment[0].variables), "AWS_LAMBDA_EXEC_WRAPPER"))
    error_message = "a custom runtime has no wrapper hook"
  }
}

run "no_host_is_refused_at_plan" {
  command = plan
  override_data {
    target = data.aws_instances.pg
    values = { private_ips = [] }
  }
  expect_failures = [aws_lambda_function.app]
}

run "two_hosts_are_refused_until_one_is_named" {
  command = plan
  override_data {
    target = data.aws_instances.pg
    values = { private_ips = ["10.0.1.20", "10.0.1.21"] }
  }
  expect_failures = [aws_lambda_function.app]
}

run "a_named_host_wins" {
  command = plan
  variables {
    pg_host = "10.0.1.21"
  }
  assert {
    condition     = aws_lambda_function.app.environment[0].variables["PG_HOST"] == "10.0.1.21"
    error_message = "pg_host must win over the search"
  }
}

run "a_missing_package_is_refused_at_plan" {
  command = plan
  variables {
    package_path = "no-such.zip"
  }
  expect_failures = [aws_lambda_function.app]
}

run "a_token_in_the_environment_is_refused" {
  command = plan
  variables {
    extra_environment = { BASTION_CLIENT_CREDENTIAL = "x" }
  }
  expect_failures = [var.extra_environment]
}

# A destroy needs one right an apply never uses: Lambda leaves its interfaces in the VPC, and the
# security group cannot go before them. Only the function's own VPC.
run "a_destroy_may_remove_the_interfaces_lambda_leaves" {
  command = plan

  assert {
    condition = output.aws_role == var.function_name && anytrue([
      for statement in jsondecode(file("deploy-policy.json")).Statement :
      contains(flatten([statement.Action]), "ec2:DeleteNetworkInterface")
      && try(statement.Condition.ArnLike["ec2:Vpc"], "") == "arn:aws:ec2:*:ACCOUNT_ID:vpc/VPC_ID"
    ])
    error_message = "deploy-policy.json must allow ec2:DeleteNetworkInterface in the function's VPC, and only there."
  }
}

run "the_stack_tag_the_deploy_policy_checks_cannot_be_replaced" {
  command = plan
  variables {
    tags = { Stack = "other", Team = "payments" }
  }
  assert {
    condition = (aws_security_group.app.tags["Stack"] == "aws-pg-client-lambda"
    && aws_security_group.app.tags["Team"] == "payments")
    error_message = "the security group must keep the Stack tag deploy-policy.json names"
  }
}
