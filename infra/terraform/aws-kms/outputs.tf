output "decision_signer_key_arn" {
  value = aws_kms_key.decision_signer.arn
}

output "decision_signer_cross_account_role_arn" {
  value = var.create_cross_account_decision_role ? aws_iam_role.decision_signer_cross_account[0].arn : null
}

output "gateway_cosigner_key_arn" {
  value = aws_kms_key.gateway_cosigner.arn
}
