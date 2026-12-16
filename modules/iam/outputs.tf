output "boundary_policy_arn" {
  value = aws_iam_policy.boundary.arn
}

output "auditor_role_arn" {
  value = aws_iam_role.auditor.arn
}

output "app_role_arn" {
  value = aws_iam_role.app.arn
}

output "app_instance_profile_name" {
  value = aws_iam_instance_profile.app.name
}

output "app_log_group_name" {
  value = aws_cloudwatch_log_group.app.name
}

output "access_analyzer_arn" {
  value = aws_accessanalyzer_analyzer.account.arn
}

output "app_role_name" {
  value = aws_iam_role.app.name
}
