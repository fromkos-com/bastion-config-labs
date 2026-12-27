# terraform test: no AWS account, no credentials.
mock_provider "aws" {
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
}

variables {
  name                      = "example"
  vpc_id                    = "vpc-1"
  subnet_ids                = ["subnet-1"]
  bastion_security_group_id = "sg-1"
  github_scope              = "acme/payments"
  github_token_parameter    = "/example/github-runner-token"
  image_id                  = "ami-1"
  runner_version            = "2.339.1"
  runner_sha256             = "0000000000000000000000000000000000000000000000000000000000000000"
  terraform_version         = "1.16.0"
  terraform_sha256          = "0000000000000000000000000000000000000000000000000000000000000000"
  remotepoint_url           = "https://example.com/remotepoint"
  remotepoint_sha256        = "0000000000000000000000000000000000000000000000000000000000000000"
}

run "a_runner_takes_one_job_and_ends" {
  command = plan
  assert {
    condition     = aws_launch_template.runner.instance_initiated_shutdown_behavior == "terminate"
    error_message = "a runner that shuts down must terminate"
  }
  assert {
    condition     = aws_launch_template.runner.metadata_options[0].http_tokens == "required"
    error_message = "a runner must require IMDSv2"
  }
}

# The instance role reads the token that registers runners, so a job that reaches the
# instance metadata reaches the token.
run "the_job_cannot_take_the_instance_role" {
  command = plan
  assert {
    condition = can(regex(
      "(?s)iptables -I OUTPUT -d 169\\.254\\.169\\.254 -m owner --uid-owner runner -j REJECT\n.*exit 1.*sudo -u runner [^\n]*run\\.sh",
      base64decode(aws_launch_template.runner.user_data)
    ))
    error_message = "the runner must block instance metadata for the job's user, and check it, before it takes a job"
  }
}

run "a_download_without_tls_is_refused" {
  command = plan
  variables {
    remotepoint_url = "http://example.com/remotepoint"
  }
  expect_failures = [var.remotepoint_url]
}
