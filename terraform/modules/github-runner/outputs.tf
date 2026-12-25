output "security_group_id" {
  description = "The runners' security group. Allow it in on Bastion Config's port in Bastion Config's own security group."
  value       = aws_security_group.runner.id
}

output "role_arn" {
  description = "The runners' instance role. It reads the GitHub token and nothing else; AWS access for a deployment comes from Bastion Config, per approved run."
  value       = aws_iam_role.runner.arn
}

output "runs_on" {
  description = "What the workflow's runs-on names."
  value       = concat(["self-hosted"], var.runner_labels)
}
