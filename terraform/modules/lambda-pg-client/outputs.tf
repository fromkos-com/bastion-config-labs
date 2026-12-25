output "function_name" {
  description = "The deployed function"
  value       = aws_lambda_function.app.function_name
}

output "aws_role" {
  description = "The role the deploy policy in Bastion Config names as the client's AWS role"
  value       = aws_iam_role.app.name
}

output "next_step" {
  description = "How to see it work"
  value       = <<-EOT
    aws lambda invoke --function-name ${aws_lambda_function.app.function_name} /dev/stdout

    "ok": true with "ssl": true is PostgreSQL's own account of the connection.
    If Bastion Config refuses the certificate, check that the deploy policy names the
    AWS role ${aws_iam_role.app.name} and that this run was approved.
  EOT
}
