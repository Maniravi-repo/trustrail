# TrustRail AWS KMS Ed25519 Terraform Module

Provisions **two separate** `ECC_NIST_EDWARDS25519` (`SIGN_VERIFY`) KMS keys enforcing TrustRail's dual-root architecture:

1. **`decision_signer`** — used by TrustRail Cloud (`AwsKmsDecisionSigner`). Splits `kms:DescribeKey`/`kms:GetPublicKey` (which do not send `kms:SigningAlgorithm`) from `kms:Sign`, which requires `Condition: { "kms:SigningAlgorithm": "ED25519_SHA_512" }`. When `create_cross_account_decision_role = true` (Stage 3), the key policy grants access strictly to the created cross-account IAM role (`aws_iam_role.decision_signer_cross_account`), enforcing `sts:AssumeRole` with a unique `sts:ExternalId` (minimum 16 chars).
2. **`gateway_cosigner`** — used by the customer-side enforcement gateway (`AwsKmsGatewaySigner`) via its local workload IAM identity (IRSA / Pod Identity / EC2 profile). Also splits metadata reads from `kms:Sign` (`ED25519_SHA_512`) and **explicitly denies** TrustRail Cloud access.

## Opt-in Live AWS KMS Integration Tests

Normal CI uses deterministic mocked `KmsOperations` tests. To verify against a real AWS KMS Ed25519 key:

```bash
# Backend decision signer (supports optional ASSUME_ROLE_ARN + EXTERNAL_ID for Stage 3)
TRUSTRAIL_RUN_AWS_KMS_IT=true \
AWS_KMS_DECISION_KEY_ARN=arn:aws:kms:... \
AWS_KMS_REGION=us-east-1 \
./backend/mvnw -f backend/pom.xml -B -Dtest=AwsKmsDecisionSignerIT test

# Gateway co-signer (customer workload identity only; no AssumeRole)
TRUSTRAIL_RUN_AWS_KMS_IT=true \
AWS_KMS_GATEWAY_KEY_ARN=arn:aws:kms:... \
AWS_KMS_REGION=us-east-1 \
./backend/mvnw -f gateway/customer-enforcement/pom.xml -B -Dtest=AwsKmsGatewaySignerIT test
```

> **Important:** Asymmetric Ed25519 keys do not use `enable_key_rotation`. Rotate keys by provisioning a new key ARN, updating the runtime configuration, and retaining the previous public key for receipt verification. AWS KMS External Key Store (XKS) supports symmetric encryption keys only and cannot be used for Ed25519 signing.
