# The lab's Lambda: one call of the shared module.
terraform {
  required_version = ">= 1.7"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  # Bastion Config keeps the state. `remotepoint deploy exec` fills this in for the run.
  backend "http" {}
}

provider "aws" {}

module "client" {
  source = "../../../terraform/modules/lambda-pg-client"

  function_name = var.function_name
  subnet_ids    = var.subnet_ids
  database      = var.database
  runtime       = var.runtime
  environment   = "lab"
  bastion       = var.bastion

  # The schema the migration makes; the function counts the rows of its tables.
  extra_environment = { PGSCHEMA = "shop" }
}

output "aws_role" {
  description = "The AWS role the deploy policy in Bastion Config names"
  value       = module.client.aws_role
}

output "next_step" {
  description = "How to see it work"
  value       = module.client.next_step
}
