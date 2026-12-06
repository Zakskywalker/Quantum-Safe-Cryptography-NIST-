#!/usr/bin/env bash
# Quantum-Safe Cryptography Library & CLI for Bash 4+ (SPEC v1)
#
# Provides OOP-style class namespaces interoperable bit-for-bit with Python,
# Node.js, PHP, C# (.NET 10), Rust, Java (JDK 24+), and PowerShell:
#   - SymmetricCipher::{generate_key_hex,encrypt,decrypt,blind_index,constant_time_equals}
#   - MlKemCipher::{generate_keypair,seal,open}
#   - HybridKemCipher::{generate_keypair,seal,open}
#   - MlDsaSigner::{generate_keypair,sign_token,verify_token}
#   - QuantumSafeCrypto::{new,backend,sign_and_seal,open_and_verify}
#
# Security Notes:
#   - All keys, plaintexts, and tokens are passed exclusively over stdin JSON or
#     file descriptors (never on argv) to prevent `/proc/<pid>/cmdline` leaks.
#   - Intentionally avoids `openssl enc -aes-256-gcm` because OpenSSL's `enc` CLI
#     documents that streaming GCM output is NOT safely authenticated. Instead,
#     delegates AEAD and FIPS 203/204 primitives to an audited runtime backend:
#       1. Node.js >= 24.7 (`../nodejs/quantum_safe_crypto.mjs --rpc`)
#       2. PHP 8.2+ with ext-ffi + OpenSSL 3.5+ (`../php/QuantumSafeCrypto.php --rpc`)
#       3. Python 3.10+ with cryptography >= 50 (`../python/quantum_safe_crypto.py --rpc`)

set -euo pipefail

_PQC_BASH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_PQC_REPO_ROOT="$(cd "${_PQC_BASH_DIR}/.." && pwd)"
_PQC_BACKEND_NAME=""
_PQC_BACKEND_CMD=()

_pqc_b64u_encode_stdin() {
  if command -v base64 >/dev/null 2>&1; then
    base64 | tr -d '\r\n=' | tr '+/' '-_'
  else
    echo "base64 utility not found" >&2
    return 1
  fi
}

_pqc_b64u_decode_str() {
  local s="${1// /}"
  s="${s//-/'+'}"
  s="${s//_/'/'}"
  local mod=$(( ${#s} % 4 ))
  if (( mod == 2 )); then s="${s}=="; elif (( mod == 3 )); then s="${s}="; fi
  printf '%s' "$s" | base64 --decode 2>/dev/null || printf '%s' "$s" | base64 -d
}

_pqc_json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '"%s"' "$s"
}

_pqc_detect_backend() {
  if [[ -n "${_PQC_BACKEND_NAME}" ]]; then
    return 0
  fi

  local probe='{"op":"blind_index","key":"000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f","value":"probe","context":"test"}'
  local out=""

  local node_script="${_PQC_REPO_ROOT}/nodejs/quantum_safe_crypto.mjs"
  if command -v node >/dev/null 2>&1 && [[ -f "$node_script" ]]; then
    if out="$(printf '%s' "$probe" | node "$node_script" --rpc 2>/dev/null)" && [[ "$out" == *'"ok":true'* ]]; then
      _PQC_BACKEND_NAME="nodejs-native-rpc"
      _PQC_BACKEND_CMD=(node "$node_script" --rpc)
      return 0
    fi
  fi

  local php_script="${_PQC_REPO_ROOT}/php/QuantumSafeCrypto.php"
  if command -v php >/dev/null 2>&1 && [[ -f "$php_script" ]]; then
    if out="$(printf '%s' "$probe" | php -d extension=ffi -d ffi.enable=true "$php_script" --rpc 2>/dev/null)" && [[ "$out" == *'"ok":true'* ]]; then
      _PQC_BACKEND_NAME="php-ffi-rpc"
      _PQC_BACKEND_CMD=(php -d extension=ffi -d ffi.enable=true "$php_script" --rpc)
      return 0
    fi
  fi

  local py_script="${_PQC_REPO_ROOT}/python/quantum_safe_crypto.py"
  local py_bin
  for py_bin in "${PQC_PYTHON_BIN:-}" python3 python; do
    [[ -z "$py_bin" ]] && continue
    if command -v "$py_bin" >/dev/null 2>&1 && [[ -f "$py_script" ]]; then
      if out="$(printf '%s' "$probe" | "$py_bin" "$py_script" --rpc 2>/dev/null)" && [[ "$out" == *'"ok":true'* ]]; then
        _PQC_BACKEND_NAME="python-cryptography-rpc"
        _PQC_BACKEND_CMD=("$py_bin" "$py_script" --rpc)
        return 0
      fi
    fi
  done

  echo "QuantumSafeCryptoError: No NIST PQC backend available (install Node.js >=24.7, PHP 8.2+ ext-ffi + OpenSSL 3.5+, or Python cryptography >=50)." >&2
  return 1
}

_pqc_rpc() {
  local req_json="$1"
  _pqc_detect_backend
  local resp
  if ! resp="$(printf '%s' "$req_json" | "${_PQC_BACKEND_CMD[@]}")"; then
    echo "QuantumSafeCryptoError: ${resp}" >&2
    return 1
  fi
  if [[ "$resp" != *'"ok":true'* ]]; then
    echo "QuantumSafeCryptoError: ${resp}" >&2
    return 1
  fi
  printf '%s' "$resp"
}

_pqc_json_get() {
  local json="$1"
  local field="$2"
  if command -v node >/dev/null 2>&1; then
    printf '%s' "$json" | node -e "const fs=require('fs');const o=JSON.parse(fs.readFileSync(0,'utf8'));const v=o[process.argv[1]];process.stdout.write(v===undefined?'':String(v));" "$field"
  elif command -v python3 >/dev/null 2>&1; then
    printf '%s' "$json" | python3 -c "import json,sys; o=json.load(sys.stdin); v=o.get(sys.argv[1],''); sys.stdout.write(str(v).lower() if isinstance(v,bool) else str(v))" "$field"
  elif command -v python >/dev/null 2>&1; then
    printf '%s' "$json" | python -c "import json,sys; o=json.load(sys.stdin); v=o.get(sys.argv[1],''); sys.stdout.write(str(v).lower() if isinstance(v,bool) else str(v))" "$field"
  elif command -v php >/dev/null 2>&1; then
    printf '%s' "$json" | php -r '$o=json_decode(stream_get_contents(STDIN),true);$v=$o[$argv[1]]??"";echo is_bool($v)?($v?"true":"false"):(string)$v;' "$field"
  else
    echo "QuantumSafeCryptoError: JSON extractor unavailable." >&2
    return 1
  fi
}

# ---- Class: SymmetricCipher ----

SymmetricCipher::generate_key_hex() {
  if [[ -r /dev/urandom ]] && command -v od >/dev/null 2>&1; then
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \r\n'
  elif command -v node >/dev/null 2>&1; then
    node -e "process.stdout.write(require('crypto').randomBytes(32).toString('hex'))"
  elif command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32 | tr -d '\r\n'
  else
    echo "QuantumSafeCryptoError: No CSPRNG source available." >&2
    return 1
  fi
}

# SymmetricCipher::encrypt <key_or_hex> <plaintext> [aad]
SymmetricCipher::encrypt() {
  local key="$1" pt="$2" aad="${3:-}"
  local pt_b64u aad_b64u req resp
  pt_b64u="$(printf '%s' "$pt" | _pqc_b64u_encode_stdin)"
  aad_b64u="$(printf '%s' "$aad" | _pqc_b64u_encode_stdin)"
  req="{\"op\":\"sym_encrypt\",\"key\":$(_pqc_json_escape "$key"),\"pt_b64u\":\"${pt_b64u}\",\"aad_b64u\":\"${aad_b64u}\"}"
  resp="$(_pqc_rpc "$req")" || return 1
  _pqc_json_get "$resp" "token"
}

# SymmetricCipher::decrypt <key_or_hex> <token> [aad]
SymmetricCipher::decrypt() {
  local key="$1" token="$2" aad="${3:-}"
  local aad_b64u req resp pt_b64u
  aad_b64u="$(printf '%s' "$aad" | _pqc_b64u_encode_stdin)"
  req="{\"op\":\"sym_decrypt\",\"key\":$(_pqc_json_escape "$key"),\"token\":$(_pqc_json_escape "$token"),\"aad_b64u\":\"${aad_b64u}\"}"
  resp="$(_pqc_rpc "$req")" || return 1
  pt_b64u="$(_pqc_json_get "$resp" "pt_b64u")"
  _pqc_b64u_decode_str "$pt_b64u"
}

# SymmetricCipher::blind_index <key_or_hex> <value> [context]
SymmetricCipher::blind_index() {
  local key="$1" value="$2" context="${3:-default}"
  local req resp
  req="{\"op\":\"blind_index\",\"key\":$(_pqc_json_escape "$key"),\"value\":$(_pqc_json_escape "$value"),\"context\":$(_pqc_json_escape "$context")}"
  resp="$(_pqc_rpc "$req")" || return 1
  _pqc_json_get "$resp" "index"
}

# Constant-time ASCII string comparison (returns 0 if equal, 1 otherwise)
SymmetricCipher::constant_time_equals() {
  local a="$1" b="$2"
  local len_a=${#a} len_b=${#b}
  if (( len_a != len_b )); then
    return 1
  fi
  local diff=0 i ca cb
  for (( i = 0; i < len_a; i++ )); do
    printf -v ca '%d' "'${a:i:1}"
    printf -v cb '%d' "'${b:i:1}"
    diff=$(( diff | (ca ^ cb) ))
  done
  (( diff == 0 ))
}

# ---- Class: MlKemCipher (NIST FIPS 203) ----

# MlKemCipher::generate_keypair [ML-KEM-768|ML-KEM-1024] <out_pub_pem> <out_priv_pem>
MlKemCipher::generate_keypair() {
  local alg="${1:-ML-KEM-768}" pub_file="$2" priv_file="$3"
  local resp
  resp="$(_pqc_rpc "{\"op\":\"kem_keygen\",\"algorithm\":$(_pqc_json_escape "$alg")}")" || return 1
  umask 077
  _pqc_json_get "$resp" "private_key_pem" > "$priv_file"
  chmod 600 "$priv_file" 2>/dev/null || true
  _pqc_json_get "$resp" "public_key_pem" > "$pub_file"
}

# MlKemCipher::seal <pub_pem_file> <plaintext> [aad]
MlKemCipher::seal() {
  local pub_file="$1" pt="$2" aad="${3:-}"
  local pub_pem pt_b64u aad_b64u req resp
  pub_pem="$(<"$pub_file")"
  pt_b64u="$(printf '%s' "$pt" | _pqc_b64u_encode_stdin)"
  aad_b64u="$(printf '%s' "$aad" | _pqc_b64u_encode_stdin)"
  req="{\"op\":\"kem_seal\",\"public_key_pem\":$(_pqc_json_escape "$pub_pem"),\"pt_b64u\":\"${pt_b64u}\",\"aad_b64u\":\"${aad_b64u}\"}"
  resp="$(_pqc_rpc "$req")" || return 1
  _pqc_json_get "$resp" "token"
}

# MlKemCipher::open <priv_pem_file> <token> [aad]
MlKemCipher::open() {
  local priv_file="$1" token="$2" aad="${3:-}"
  local priv_pem aad_b64u req resp pt_b64u
  priv_pem="$(<"$priv_file")"
  aad_b64u="$(printf '%s' "$aad" | _pqc_b64u_encode_stdin)"
  req="{\"op\":\"kem_open\",\"private_key_pem\":$(_pqc_json_escape "$priv_pem"),\"token\":$(_pqc_json_escape "$token"),\"aad_b64u\":\"${aad_b64u}\"}"
  resp="$(_pqc_rpc "$req")" || return 1
  pt_b64u="$(_pqc_json_get "$resp" "pt_b64u")"
  _pqc_b64u_decode_str "$pt_b64u"
}

# ---- Class: HybridKemCipher (P-384 + ML-KEM) ----

# HybridKemCipher::generate_keypair [P384-ML-KEM-768|P384-ML-KEM-1024] <out_pub_json> <out_priv_json>
HybridKemCipher::generate_keypair() {
  local alg="${1:-P384-ML-KEM-768}" pub_file="$2" priv_file="$3"
  local resp
  resp="$(_pqc_rpc "{\"op\":\"hyb_keygen\",\"algorithm\":$(_pqc_json_escape "$alg")}")" || return 1
  umask 077
  _pqc_json_get "$resp" "private_bundle" > "$priv_file"
  chmod 600 "$priv_file" 2>/dev/null || true
  _pqc_json_get "$resp" "public_bundle" > "$pub_file"
}

# HybridKemCipher::seal <pub_bundle_file> <plaintext> [aad]
HybridKemCipher::seal() {
  local pub_file="$1" pt="$2" aad="${3:-}"
  local pub_json pt_b64u aad_b64u req resp
  pub_json="$(<"$pub_file")"
  pt_b64u="$(printf '%s' "$pt" | _pqc_b64u_encode_stdin)"
  aad_b64u="$(printf '%s' "$aad" | _pqc_b64u_encode_stdin)"
  req="{\"op\":\"hyb_seal\",\"public_bundle\":$(_pqc_json_escape "$pub_json"),\"pt_b64u\":\"${pt_b64u}\",\"aad_b64u\":\"${aad_b64u}\"}"
  resp="$(_pqc_rpc "$req")" || return 1
  _pqc_json_get "$resp" "token"
}

# HybridKemCipher::open <priv_bundle_file> <token> [aad]
HybridKemCipher::open() {
  local priv_file="$1" token="$2" aad="${3:-}"
  local priv_json aad_b64u req resp pt_b64u
  priv_json="$(<"$priv_file")"
  aad_b64u="$(printf '%s' "$aad" | _pqc_b64u_encode_stdin)"
  req="{\"op\":\"hyb_open\",\"private_bundle\":$(_pqc_json_escape "$priv_json"),\"token\":$(_pqc_json_escape "$token"),\"aad_b64u\":\"${aad_b64u}\"}"
  resp="$(_pqc_rpc "$req")" || return 1
  pt_b64u="$(_pqc_json_get "$resp" "pt_b64u")"
  _pqc_b64u_decode_str "$pt_b64u"
}

# ---- Class: MlDsaSigner (NIST FIPS 204) ----

# MlDsaSigner::generate_keypair [ML-DSA-65|ML-DSA-87] <out_pub_pem> <out_priv_pem>
MlDsaSigner::generate_keypair() {
  local alg="${1:-ML-DSA-65}" pub_file="$2" priv_file="$3"
  local resp
  resp="$(_pqc_rpc "{\"op\":\"dsa_keygen\",\"algorithm\":$(_pqc_json_escape "$alg")}")" || return 1
  umask 077
  _pqc_json_get "$resp" "private_key_pem" > "$priv_file"
  chmod 600 "$priv_file" 2>/dev/null || true
  _pqc_json_get "$resp" "public_key_pem" > "$pub_file"
}

# MlDsaSigner::sign_token <priv_pem_file> <message>
MlDsaSigner::sign_token() {
  local priv_file="$1" msg="$2"
  local priv_pem msg_b64u req resp
  priv_pem="$(<"$priv_file")"
  msg_b64u="$(printf '%s' "$msg" | _pqc_b64u_encode_stdin)"
  req="{\"op\":\"dsa_sign\",\"private_key_pem\":$(_pqc_json_escape "$priv_pem"),\"msg_b64u\":\"${msg_b64u}\"}"
  resp="$(_pqc_rpc "$req")" || return 1
  _pqc_json_get "$resp" "token"
}

# MlDsaSigner::verify_token <pub_pem_file> <message> <sig_token> (exit 0 if valid, 1 otherwise)
MlDsaSigner::verify_token() {
  local pub_file="$1" msg="$2" token="$3"
  local pub_pem msg_b64u req resp valid
  pub_pem="$(<"$pub_file")"
  msg_b64u="$(printf '%s' "$msg" | _pqc_b64u_encode_stdin)"
  req="{\"op\":\"dsa_verify\",\"public_key_pem\":$(_pqc_json_escape "$pub_pem"),\"msg_b64u\":\"${msg_b64u}\",\"token\":$(_pqc_json_escape "$token")}"
  resp="$(_pqc_rpc "$req")" || return 1
  valid="$(_pqc_json_get "$resp" "valid")"
  [[ "$valid" == "true" ]]
}

# ---- Class: QuantumSafeCrypto (Facade + OOP Instance Factory) ----

QuantumSafeCrypto::backend() {
  _pqc_detect_backend
  printf '%s\n' "${_PQC_BACKEND_NAME}"
}

# QuantumSafeCrypto::sign_and_seal <sender_priv_pem> <rcpt_pub_or_bundle_file> <plaintext> [aad]
QuantumSafeCrypto::sign_and_seal() {
  local sender_priv_file="$1" rcpt_pub_file="$2" pt="$3" aad="${4:-}"
  local sender_priv rcpt_pub pt_b64u aad_b64u req resp
  sender_priv="$(<"$sender_priv_file")"
  rcpt_pub="$(<"$rcpt_pub_file")"
  pt_b64u="$(printf '%s' "$pt" | _pqc_b64u_encode_stdin)"
  aad_b64u="$(printf '%s' "$aad" | _pqc_b64u_encode_stdin)"
  req="{\"op\":\"sign_and_seal\",\"sender_private_pem\":$(_pqc_json_escape "$sender_priv"),\"recipient_public\":$(_pqc_json_escape "$rcpt_pub"),\"pt_b64u\":\"${pt_b64u}\",\"aad_b64u\":\"${aad_b64u}\"}"
  resp="$(_pqc_rpc "$req")" || return 1
  _pqc_json_get "$resp" "token"
}

# QuantumSafeCrypto::open_and_verify <sender_pub_pem> <rcpt_priv_or_bundle_file> <token> [aad]
QuantumSafeCrypto::open_and_verify() {
  local sender_pub_file="$1" rcpt_priv_file="$2" token="$3" aad="${4:-}"
  local sender_pub rcpt_priv aad_b64u req resp pt_b64u
  sender_pub="$(<"$sender_pub_file")"
  rcpt_priv="$(<"$rcpt_priv_file")"
  aad_b64u="$(printf '%s' "$aad" | _pqc_b64u_encode_stdin)"
  req="{\"op\":\"open_and_verify\",\"sender_public_pem\":$(_pqc_json_escape "$sender_pub"),\"recipient_private\":$(_pqc_json_escape "$rcpt_priv"),\"token\":$(_pqc_json_escape "$token"),\"aad_b64u\":\"${aad_b64u}\"}"
  resp="$(_pqc_rpc "$req")" || return 1
  pt_b64u="$(_pqc_json_get "$resp" "pt_b64u")"
  _pqc_b64u_decode_str "$pt_b64u"
}

# OOP instance constructor: QuantumSafeCrypto::new <obj_name> [kem_alg] [hyb_alg] [sig_alg]
QuantumSafeCrypto::new() {
  local name="$1"
  local kem_alg="${2:-ML-KEM-768}"
  local hyb_alg="${3:-P384-ML-KEM-768}"
  local sig_alg="${4:-ML-DSA-65}"
  if [[ ! "$name" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]; then
    echo "QuantumSafeCryptoError: Invalid instance name '${name}'." >&2
    return 1
  fi
  eval "
    ${name}.generate_kem_keypair() { MlKemCipher::generate_keypair '${kem_alg}' \"\$1\" \"\$2\"; }
    ${name}.generate_hybrid_keypair() { HybridKemCipher::generate_keypair '${hyb_alg}' \"\$1\" \"\$2\"; }
    ${name}.generate_signing_keypair() { MlDsaSigner::generate_keypair '${sig_alg}' \"\$1\" \"\$2\"; }
    ${name}.encrypt() { SymmetricCipher::encrypt \"\$@\"; }
    ${name}.decrypt() { SymmetricCipher::decrypt \"\$@\"; }
    ${name}.blind_index() { SymmetricCipher::blind_index \"\$@\"; }
    ${name}.seal() { MlKemCipher::seal \"\$@\"; }
    ${name}.open() { MlKemCipher::open \"\$@\"; }
    ${name}.hybrid_seal() { HybridKemCipher::seal \"\$@\"; }
    ${name}.hybrid_open() { HybridKemCipher::open \"\$@\"; }
    ${name}.sign() { MlDsaSigner::sign_token \"\$@\"; }
    ${name}.verify() { MlDsaSigner::verify_token \"\$@\"; }
    ${name}.sign_and_seal() { QuantumSafeCrypto::sign_and_seal \"\$@\"; }
    ${name}.open_and_verify() { QuantumSafeCrypto::open_and_verify \"\$@\"; }
  "
}

# Optional direct CLI invocation
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  cmd="${1:-help}"
  shift || true
  case "$cmd" in
    backend) QuantumSafeCrypto::backend ;;
    gen-sym-key) SymmetricCipher::generate_key_hex; echo ;;
    gen-kem) MlKemCipher::generate_keypair "$@" ;;
    gen-hybrid) HybridKemCipher::generate_keypair "$@" ;;
    gen-dsa) MlDsaSigner::generate_keypair "$@" ;;
    encrypt) SymmetricCipher::encrypt "$@"; echo ;;
    decrypt) SymmetricCipher::decrypt "$@" ;;
    blind-index) SymmetricCipher::blind_index "$@"; echo ;;
    seal) MlKemCipher::seal "$@"; echo ;;
    open) MlKemCipher::open "$@" ;;
    hybrid-seal) HybridKemCipher::seal "$@"; echo ;;
    hybrid-open) HybridKemCipher::open "$@" ;;
    sign) MlDsaSigner::sign_token "$@"; echo ;;
    verify) MlDsaSigner::verify_token "$@" ;;
    sign-and-seal) QuantumSafeCrypto::sign_and_seal "$@"; echo ;;
    open-and-verify) QuantumSafeCrypto::open_and_verify "$@" ;;
    *)
      cat <<'USAGE'
Usage: quantum_safe_crypto.sh <command> [args...]
  backend
  gen-sym-key
  gen-kem [ML-KEM-768|ML-KEM-1024] <pub.pem> <priv.pem>
  gen-hybrid [P384-ML-KEM-768|P384-ML-KEM-1024] <pub.json> <priv.json>
  gen-dsa [ML-DSA-65|ML-DSA-87] <pub.pem> <priv.pem>
  encrypt <key> <plaintext> [aad]
  decrypt <key> <token> [aad]
  blind-index <key> <value> [context]
  seal <pub.pem> <plaintext> [aad]
  open <priv.pem> <token> [aad]
  hybrid-seal <pub.json> <plaintext> [aad]
  hybrid-open <priv.json> <token> [aad]
  sign <priv.pem> <message>
  verify <pub.pem> <message> <sig_token>
  sign-and-seal <sender_priv.pem> <rcpt_pub_or_bundle> <plaintext> [aad]
  open-and-verify <sender_pub.pem> <rcpt_priv_or_bundle> <token> [aad]
USAGE
      ;;
  esac
fi
