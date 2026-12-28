terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.60.0"
    }
  }
}

# 1. TrustRail Cloud Decision Signing Key (Stage 2: TrustRail account, or Stage 3: Customer account with STS ExternalId).
resource "aws_kms_key" "decision_signer" {
  description              = "TrustRail decision receipt signing key (Ed25519)"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_EDWARDS25519"
  deletion_window_in_days  = 30
  enable_key_rotation      = false # Asymmetric keys rotate via new key ARN + old public key retention

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableRootAdmin"
        Effect    = "Allow"
        Principal = { AWS = var.kms_admin_principal_arn }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowDecisionSignerEd25519Only"
        Effect    = "Allow"
        Principal = { AWS = var.decision_signer_principal_arn }
        Action = [
          "kms:DescribeKey",
          "kms:GetPublicKey",
          "kms:Sign"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "kms:SigningAlgorithm" = "ED25519_SHA_512"
          }
        }
      }
    ]
  })
}

resource "aws_kms_alias" "decision_signer" {
  name          = "alias/trustrail-decision-signer-${var.environment}"
  target_key_id = aws_kms_key.decision_signer.key_id
}

# 2. Optional Stage 3 cross-account role for TrustRail Cloud to assume (requires ExternalId).
resource "aws_iam_role" "decision_signer_cross_account" {
  count = var.create_cross_account_decision_role ? 1 : 0
  name  = "trustrail-decision-signer-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = var.trustrail_cloud_workload_role_arn }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = {
          "sts:ExternalId" = var.decision_role_external_id
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "decision_signer_cross_account" {
  count = var.create_cross_account_decision_role ? 1 : 0
  name  = "trustrail-decision-sign-only"
  role  = aws_iam_role.decision_signer_cross_account[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:DescribeKey", "kms:GetPublicKey", "kms:Sign"]
      Resource = aws_kms_key.decision_signer.arn
      Condition = {
        StringEquals = {
          "kms:SigningAlgorithm" = "ED25519_SHA_512"
        }
      }
    }]
  })
}

# 3. Customer-Side Gateway Co-Signing Key (SEPARATE key; TrustRail Cloud has NO access).
resource "aws_kms_key" "gateway_cosigner" {
  description              = "TrustRail customer enforcement gateway co-signing key (Ed25519)"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_EDWARDS25519"
  deletion_window_in_days  = 30
  enable_key_rotation      = false

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableCustomerRootAdmin"
        Effect    = "Allow"
        Principal = { AWS = var.kms_admin_principal_arn }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowCustomerGatewayWorkloadOnly"
        Effect    = "Allow"
        Principal = { AWS = var.gateway_workload_role_arn }
        Action = [
          "kms:DescribeKey",
          "kms:GetPublicKey",
          "kms:Sign"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "kms:SigningAlgorithm" = "ED25519_SHA_512"
          }
        }
      },
      {
        Sid       = "DenyTrustRailCloudAccessToGatewayKey"
        Effect    = "Deny"
        Principal = { AWS = var.trustrail_cloud_workload_role_arn }
        Action    = "kms:*"
        Resource  = "*"
      }
    ]
  })
}

resource "aws_kms_alias" "gateway_cosigner" {
  name          = "alias/trustrail-gateway-cosigner-${var.environment}"
  target_key_id = aws_kms_key.gateway_cosigner.key_id
}
