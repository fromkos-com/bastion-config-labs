variable "name" {
  description = "Name of the runner group."
  type        = string
  default     = "bastion-lab"
}

variable "vpc_id" {
  description = "The VPC of your Bastion Config."
  type        = string
}

variable "subnet_ids" {
  description = "Private subnets with a NAT gateway, in that VPC."
  type        = list(string)
}

variable "bastion_security_group_id" {
  description = "The security group of the Bastion Config instance."
  type        = string
}

variable "github_scope" {
  description = "Your private repository: owner/name."
  type        = string
}

variable "github_token_parameter" {
  description = "The SSM SecureString parameter that holds the GitHub token."
  type        = string
  default     = "/bastion-lab/github-runner-token"
}

variable "remotepoint_url" {
  description = "Set by up.sh."
  type        = string
}

variable "remotepoint_sha256" {
  description = "Set by up.sh."
  type        = string
}
