# One single-job GitHub runner in the VPC of your Bastion Config. Started by up.sh,
# removed by down.sh. Its state is a local file: it is infrastructure of the
# lab, not of the Lambda.
terraform {
  required_version = ">= 1.6"
}

# The region comes from AWS_REGION.
provider "aws" {}

module "runner" {
  source                    = "../../../terraform/modules/github-runner"
  name                      = var.name
  vpc_id                    = var.vpc_id
  subnet_ids                = var.subnet_ids
  bastion_security_group_id = var.bastion_security_group_id
  github_scope              = var.github_scope
  github_token_parameter    = var.github_token_parameter
  runner_labels             = ["bastion-dev"]
  runner_version            = "2.339.1"
  runner_sha256             = "54f810059f43463d2caf9d57fec2fc04fab8f57fd207c6d77be57ff7f07ba11f"
  terraform_version         = "1.16.0"
  terraform_sha256          = "41d05b927aa174f15d1228c4eba832a323b716c68b415ef5a00179f46cc602d3"
  remotepoint_url           = var.remotepoint_url
  remotepoint_sha256        = var.remotepoint_sha256
}
