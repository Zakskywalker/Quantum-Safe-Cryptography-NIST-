#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=quantum_safe_crypto.sh
source "${SCRIPT_DIR}/quantum_safe_crypto.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Bash PQC backend mode: $(QuantumSafeCrypto::backend)"

# 1. Symmetric AES-256-GCM + Blind Index
key="$(SymmetricCipher::generate_key_hex)"
[[ ${#key} -eq 64 ]]
tok="$(SymmetricCipher::encrypt "$key" "Top-secret bash payload" "aad=1")"
[[ "$tok" == PQENC:v1:* ]]
pt="$(SymmetricCipher::decrypt "$key" "$tok" "aad=1")"
[[ "$pt" == "Top-secret bash payload" ]]
if SymmetricCipher::decrypt "$key" "$tok" "wrong-aad" >/dev/null 2>&1; then
  echo "[FAIL] Wrong AAD should fail" >&2
  exit 1
fi
i1="$(SymmetricCipher::blind_index "$key" "  Alice@Example.COM " "email")"
i2="$(SymmetricCipher::blind_index "$key" "alice@example.com" "email")"
i3="$(SymmetricCipher::blind_index "$key" "alice@example.com" "ip")"
SymmetricCipher::constant_time_equals "$i1" "$i2"
[[ "$i1" != "$i3" ]]
echo "[PASS] symmetric AES-256-GCM & blind index"

# 2. OOP instance factory + ML-KEM + Hybrid + ML-DSA + Sign-Then-Seal
QuantumSafeCrypto::new qsc "ML-KEM-768" "P384-ML-KEM-768" "ML-DSA-65"

qsc.generate_kem_keypair "$TMP_DIR/kem_pub.pem" "$TMP_DIR/kem_priv.pem"
kem_tok="$(qsc.seal "$TMP_DIR/kem_pub.pem" "ML-KEM bash secret" "hdr")"
[[ "$kem_tok" == PQKEM:v1:ML-KEM-768:* ]]
[[ "$(qsc.open "$TMP_DIR/kem_priv.pem" "$kem_tok" "hdr")" == "ML-KEM bash secret" ]]
echo "[PASS] ML-KEM-768"

qsc.generate_hybrid_keypair "$TMP_DIR/hyb_pub.json" "$TMP_DIR/hyb_priv.json"
hyb_tok="$(qsc.hybrid_seal "$TMP_DIR/hyb_pub.json" "Hybrid bash secret" "ctx")"
[[ "$hyb_tok" == PQHYB:v1:P384-ML-KEM-768:* ]]
[[ "$(qsc.hybrid_open "$TMP_DIR/hyb_priv.json" "$hyb_tok" "ctx")" == "Hybrid bash secret" ]]
echo "[PASS] Hybrid P384-ML-KEM-768"

qsc.generate_signing_keypair "$TMP_DIR/dsa_pub.pem" "$TMP_DIR/dsa_priv.pem"
sig_tok="$(qsc.sign "$TMP_DIR/dsa_priv.pem" "signed document")"
[[ "$sig_tok" == PQSIG:v1:ML-DSA-65:* ]]
qsc.verify "$TMP_DIR/dsa_pub.pem" "signed document" "$sig_tok"
if qsc.verify "$TMP_DIR/dsa_pub.pem" "tampered" "$sig_tok"; then
  echo "[FAIL] Tampered signature should fail" >&2
  exit 1
fi
echo "[PASS] ML-DSA-65"

env_tok="$(qsc.sign_and_seal "$TMP_DIR/dsa_priv.pem" "$TMP_DIR/hyb_pub.json" "authenticated bash msg" "meta")"
[[ "$(qsc.open_and_verify "$TMP_DIR/dsa_pub.pem" "$TMP_DIR/hyb_priv.json" "$env_tok" "meta")" == "authenticated bash msg" ]]
echo "[PASS] QuantumSafeCrypto OOP instance sign_and_seal / open_and_verify"

echo "ALL_BASH_PQC_TESTS_PASSED"
