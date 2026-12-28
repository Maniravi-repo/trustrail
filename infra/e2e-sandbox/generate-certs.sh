#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="$(cd "$(dirname "$0")" && pwd)/generated"
mkdir -p "$OUT_DIR"
PASSWORD="sandbox-only-changeit"

gen_signed() {
  local name="$1" alias="$2" dname="$3" ext="${4:-}"
  rm -f "$OUT_DIR/$name.p12" "$OUT_DIR/$name.csr" "$OUT_DIR/$name.cer"
  keytool -genkeypair -alias "$alias" -keyalg RSA -keysize 2048 -validity 30 \
    -dname "$dname" -storetype PKCS12 -keystore "$OUT_DIR/$name.p12" \
    -storepass "$PASSWORD" -keypass "$PASSWORD"
  keytool -certreq -alias "$alias" -keystore "$OUT_DIR/$name.p12" \
    -storepass "$PASSWORD" -file "$OUT_DIR/$name.csr"
  if [[ -n "$ext" ]]; then
    keytool -gencert -alias ca -keystore "$OUT_DIR/ca.p12" -storepass "$PASSWORD" \
      -infile "$OUT_DIR/$name.csr" -outfile "$OUT_DIR/$name.cer" -validity 30 -ext "$ext"
  else
    keytool -gencert -alias ca -keystore "$OUT_DIR/ca.p12" -storepass "$PASSWORD" \
      -infile "$OUT_DIR/$name.csr" -outfile "$OUT_DIR/$name.cer" -validity 30
  fi
  keytool -importcert -noprompt -alias ca -file "$OUT_DIR/ca.cer" -keystore "$OUT_DIR/$name.p12" -storepass "$PASSWORD"
  keytool -importcert -noprompt -alias "$alias" -file "$OUT_DIR/$name.cer" -keystore "$OUT_DIR/$name.p12" -storepass "$PASSWORD"
  rm -f "$OUT_DIR/$name.csr" "$OUT_DIR/$name.cer"
}

rm -f "$OUT_DIR/ca.p12" "$OUT_DIR/ca.cer" "$OUT_DIR/truststore.p12"
keytool -genkeypair -alias ca -keyalg RSA -keysize 2048 -validity 365 \
  -dname "CN=TrustRail-Sandbox-CA" -ext bc:c=ca:true \
  -storetype PKCS12 -keystore "$OUT_DIR/ca.p12" -storepass "$PASSWORD" -keypass "$PASSWORD"
keytool -exportcert -alias ca -keystore "$OUT_DIR/ca.p12" -storepass "$PASSWORD" -file "$OUT_DIR/ca.cer"
keytool -importcert -noprompt -alias sandbox-ca -file "$OUT_DIR/ca.cer" \
  -storetype PKCS12 -keystore "$OUT_DIR/truststore.p12" -storepass "$PASSWORD"

gen_signed "gateway-tls" "gw-tls" "CN=gateway" "san=dns:gateway,dns:localhost,ip:127.0.0.1"
gen_signed "gateway-client" "gw-client" "CN=trustrail-local-integration" "san=dns:trustrail-local-integration,uri:urn:trustrail:gateway:trustrail-local-integration"
gen_signed "sandbox-services" "mock-srv" "CN=mock-bank" "san=dns:mock-bank,dns:mock-kms,dns:localhost,ip:127.0.0.1"

if command -v openssl >/dev/null 2>&1; then
  openssl pkcs12 -in "$OUT_DIR/sandbox-services.p12" -passin "pass:$PASSWORD" -nodes -nocerts -out "$OUT_DIR/sandbox-services-key.pem"
  openssl pkcs12 -in "$OUT_DIR/sandbox-services.p12" -passin "pass:$PASSWORD" -clcerts -nokeys -out "$OUT_DIR/sandbox-services-cert.pem"
  openssl x509 -inform DER -in "$OUT_DIR/ca.cer" -out "$OUT_DIR/ca.pem"
fi

cat > "$OUT_DIR/.env.sandbox" <<EOF
GATEWAY_AUTH_TOKEN=sandbox-exec-token-change-me
GATEWAY_REVOCATION_AUTH_TOKEN=sandbox-rev-token-change-me
GATEWAY_DB_PASSWORD=trustrail_gw_sandbox_only
GATEWAY_TLS_PASSWORD=$PASSWORD
GATEWAY_MTLS_PASSWORD=$PASSWORD
SANDBOX_BANK_TOKEN=sandbox-bank-token
SANDBOX_KMS_TOKEN=sandbox-kms-token
SANDBOX_DLQ_WEBHOOK_SECRET=sandbox-dlq-hmac-secret
EOF

echo "Generated sandbox mTLS stores and .env.sandbox in $OUT_DIR"
