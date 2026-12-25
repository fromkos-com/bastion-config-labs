variable "name" {
  description = "Name of the runner group: its instances, role and security group carry it."
  type        = string

  validation {
    condition     = can(regex("^[a-zA-Z][a-zA-Z0-9-]{0,40}$", var.name))
    error_message = "name must start with a letter and hold only letters, digits and dashes (at most 41)."
  }
}

variable "vpc_id" {
  description = "The VPC of this environment's Bastion Config."
  type        = string
}

variable "subnet_ids" {
  description = "Private subnets for the runners. They need a route out (NAT) to GitHub and the download sites; nothing routes in."
  type        = list(string)
}

variable "github_scope" {
  description = "Where the runners register: an organisation (\"acme\") or one repository (\"acme/payments\")."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)?$", var.github_scope))
    error_message = "github_scope must be an organisation or owner/repository."
  }
}

variable "github_token_parameter" {
  description = "SSM SecureString parameter holding a GitHub token that may register self-hosted runners in github_scope (fine-grained: Administration write on the repository, or Self-hosted runners write on the organisation). The runner uses it once, to get a single-job runner configuration."
  type        = string
}

variable "github_token_kms_key_arn" {
  description = "The KMS key that encrypts github_token_parameter, when it is not the account's aws/ssm key."
  type        = string
  default     = null
}

variable "runner_labels" {
  description = "Labels the workflow's runs-on names."
  type        = list(string)
  default     = ["bastion-vpc"]
}

variable "runner_version" {
  description = "GitHub Actions runner version (https://github.com/actions/runner/releases)."
  type        = string
}

variable "runner_sha256" {
  description = "SHA-256 of actions-runner-linux-x64-<runner_version>.tar.gz, from its release page."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.runner_sha256))
    error_message = "runner_sha256 must be 64 lower-case hex digits."
  }
}

variable "remotepoint_url" {
  description = "HTTPS address of the remotepoint binary (linux x86-64) the deploy steps run."
  type        = string

  validation {
    condition     = startswith(var.remotepoint_url, "https://")
    error_message = "remotepoint_url must be an https:// address."
  }
}

variable "remotepoint_sha256" {
  description = "SHA-256 of the remotepoint binary at remotepoint_url."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.remotepoint_sha256))
    error_message = "remotepoint_sha256 must be 64 lower-case hex digits."
  }
}

variable "terraform_version" {
  description = "Terraform version the runner installs from releases.hashicorp.com (1.6 or later: the state backend's CA setting)."
  type        = string
}

variable "terraform_sha256" {
  description = "SHA-256 of terraform_<terraform_version>_linux_amd64.zip, from its SHA256SUMS file."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.terraform_sha256))
    error_message = "terraform_sha256 must be 64 lower-case hex digits."
  }
}

variable "waiting_runners" {
  description = "How many runners wait for a job. Each takes one job and is then replaced."
  type        = number
  default     = 1

  validation {
    condition     = var.waiting_runners >= 1 && var.waiting_runners <= 20
    error_message = "waiting_runners must be between 1 and 20."
  }
}

variable "instance_type" {
  description = "EC2 instance type of a runner."
  type        = string
  default     = "t3.small"
}

variable "image_id" {
  description = "AMI of the runners. Null for the latest Amazon Linux 2023 (x86-64), which carries the AWS CLI the runner needs."
  type        = string
  default     = null
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}

variable "bastion_security_group_id" {
  description = "The security group of this environment's Bastion Config instance. The module lets the runners in on bastion_port there."
  type        = string
}

variable "bastion_port" {
  description = "The port the Bastion Config instance itself serves its console on. The runner talks to the instance, not to a load balancer that ends TLS: remotepoint checks Bastion Config's own TLS root."
  type        = number
  default     = 8443
}
