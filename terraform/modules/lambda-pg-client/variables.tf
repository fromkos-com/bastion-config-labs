# function_name, bastion and subnet_ids say what to deploy and where. None is a
# secret.

variable "function_name" {
  description = "The function's name. Its IAM role gets the same name: that is the AWS role the deploy policy in Bastion Config names."
  type        = string

  validation {
    condition     = can(regex("^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$", var.function_name))
    error_message = "function_name must be 2-64 letters, digits, hyphens or underscores, starting with a letter or digit."
  }
}

variable "bastion" {
  description = "Which certificate this application uses. A key admin copies it from the client's enrollment in Bastion Config, with \"Copy deploy settings\"."
  type = object({
    delivery_url = string
    domain       = string
    enrollment   = string
    pg_target    = string
  })

  validation {
    condition     = startswith(var.bastion.delivery_url, "https://")
    error_message = "bastion.delivery_url must start with https://. Copy the block from the enrollment in Bastion Config."
  }
  validation {
    condition     = can(regex("^[^/]+/[^/]+$", var.bastion.pg_target))
    error_message = "bastion.pg_target must be <database host name>/<database user>. Copy the block from the enrollment in Bastion Config."
  }
}

variable "subnet_ids" {
  description = "Private subnets in the database's VPC whose route to the internet goes through a NAT gateway: the function reaches PostgreSQL inside the VPC and Bastion Config through the NAT."
  type        = list(string)

  validation {
    condition     = length(var.subnet_ids) > 0 && alltrue([for id in var.subnet_ids : startswith(id, "subnet-")])
    error_message = "subnet_ids needs at least one subnet id, like subnet-0123456789abcdef0."
  }
}

variable "database" {
  description = "The database to connect to."
  type        = string
  default     = "postgres"
}

variable "pg_host" {
  description = "PostgreSQL's private address. Empty finds the host Bastion Config built for this domain."
  type        = string
  default     = ""
}

variable "package_path" {
  description = "The deployment package build.sh writes."
  type        = string
  default     = ".build/app.zip"
}

variable "runtime" {
  description = "The Lambda runtime: nodejs22.x for the TypeScript client, provided.al2023 for the Rust one."
  type        = string
  default     = "nodejs22.x"
}

variable "extra_environment" {
  description = "More environment variables for the function. They are kept in the Terraform state and shown by AWS, so never a secret."
  type        = map(string)
  default     = {}

  validation {
    condition     = !contains(keys(var.extra_environment), "BASTION_CLIENT_CREDENTIAL")
    error_message = "A Lambda needs no BASTION_CLIENT_CREDENTIAL, and refuses one: its AWS role gets the certificate once a deploy run is approved."
  }
}

variable "timeout_seconds" {
  description = "Function timeout. The default allows for collecting the certificate on a cold start."
  type        = number
  default     = 30
}

variable "memory_mb" {
  description = "Function memory, which also sets its share of CPU."
  type        = number
  default     = 256
}

variable "log_retention_days" {
  description = "How long CloudWatch keeps the function's log."
  type        = number
  default     = 14
}

variable "environment" {
  description = "The Environment tag on everything this module creates."
  type        = string
  default     = "prod"
}

variable "tags" {
  description = "More tags for everything this module creates. Stack, Environment and ManagedBy are the module's own."
  type        = map(string)
  default     = {}
}
