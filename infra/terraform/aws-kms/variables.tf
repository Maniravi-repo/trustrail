variable "environment" {
  type        = string
  description = "Environment name (e.g. sandbox, staging, prod)."
}

variable "kms_admin_principal_arn" {
  type        = string
  description = "AWS IAM ARN for key administration (separate from runtime workload roles)."
}

variable "decision_signer_principal_arn" {
  type        = string
  description = "IAM role ARN allowed to sign TrustRail decision receipts."
}

variable "gateway_workload_role_arn" {
  type        = string
  description = "Customer-side gateway workload IAM role ARN (IRSA / Pod Identity / EC2 profile)."
}

variable "trustrail_cloud_workload_role_arn" {
  type        = string
  description = "TrustRail Cloud runtime IAM role ARN (explicitly denied on gateway co-signer key)."
}

variable "create_cross_account_decision_role" {
  type        = bool
  default     = false
  description = "Enable Stage 3 cross-account STS AssumeRole with mandatory ExternalId for decision signing."
}

variable "decision_role_external_id" {
  type        = string
  default     = ""
  sensitive   = true
  description = "Unique ExternalId required when create_cross_account_decision_role=true."

  validation {
    condition     = !var.create_cross_account_decision_role || length(trimspace(var.decision_role_external_id)) >= 16
    error_message = "decision_role_external_id must be at least 16 characters when cross-account role is enabled."
  }
}
