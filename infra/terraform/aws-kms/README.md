# TrustRail AWS KMS Ed25519 Terraform Module

Provisions **two separate** `ECC_NIST_EDWARDS25519` (`SIGN_VERIFY`) KMS keys enforcing TrustRail's dual-root architecture:

1. **`decision_signer`** — used by TrustRail Cloud (`AwsKmsDecisionSigner`). Restricts `kms:Sign` with `Condition: { "kms:SigningAlgorithm": "ED25519_SHA_512" }`. Optional Stage 3 cross-account `sts:AssumeRole` role requires a unique `sts:ExternalId` (minimum 16 chars).
2. **`gateway_cosigner`** — used by the customer-side enforcement gateway (`AwsKmsGatewaySigner`) via its local workload IAM identity (IRSA / Pod Identity / EC2 profile). **Explicitly denies** TrustRail Cloud access to the gateway co-signing key.

> **Important:** Asymmetric Ed25519 keys do not use `enable_key_rotation`. Rotate keys by provisioning a new key ARN, updating the runtime configuration, and retaining the previous public key for receipt verification. AWS KMS External Key Store (XKS) supports symmetric encryption keys only and cannot be used for Ed25519 signing.
