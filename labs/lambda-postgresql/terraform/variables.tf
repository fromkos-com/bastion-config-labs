variable "function_name" {
  description = "The function's name, and its AWS role's."
  type        = string
}

variable "subnet_ids" {
  description = "Private subnets with a NAT gateway, in the database's VPC."
  type        = list(string)
}

variable "database" {
  description = "The database to connect to."
  type        = string
}

variable "runtime" {
  description = "nodejs22.x for the TypeScript client, provided.al2023 for the Rust one."
  type        = string
  default     = "nodejs22.x"
}

variable "bastion" {
  description = "\"Copy deploy settings\" from the client's enrollment in Bastion Config."
  type = object({
    delivery_url = string
    domain       = string
    enrollment   = string
    pg_target    = string
  })
}
