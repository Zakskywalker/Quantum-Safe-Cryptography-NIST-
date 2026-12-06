# Quantum-Safe Cryptography Cross-Language Wire Format Specification (`v1`)

This specification defines the normative algorithms, key encodings, key derivations,
and token wire formats implemented identically across all 8 language libraries in
`quantum_safe_crypto/`:

- **Python** (`python/quantum_safe_crypto.py`)
- **Node.js** (`nodejs/quantum_safe_crypto.mjs`)
- **PHP** (`php/QuantumSafeCrypto.php`)
- **C# / .NET 10** (`csharp/QuantumSafeCrypto.cs`)
- **Rust** (`rust/src/lib.rs`)
- **Java / JDK 24+** (`java/src/main/java/com/quantumsafe/crypto/QuantumSafeCrypto.java`)
- **PowerShell** (`powershell/QuantumSafeCrypto.psm1`)
- **Bash** (`bash/quantum_safe_crypto.sh`)

Every conforming implementation **MUST** accept and produce bit-for-bit interoperable
keys, tokens, ciphertexts, and signatures defined below.

---

## 1. Primitive Suite & Security Levels

| Role | Algorithm ID | Standard | Security Category |
|---|---|---|---|
| Symmetric AEAD | `AES-256-GCM` | NIST FIPS 197 / SP 800-38D | 256-bit key (128-bit post-quantum vs. Grover) |
| Key Derivation | `HKDF-SHA-384` | RFC 5869 / FIPS 180-4 | 384-bit digest (192-bit PQ collision resistance) |
| Hash / Blind Index | `HMAC-SHA-384` (256-bit output) | RFC 2104 / FIPS 180-4 | 256-bit MAC tag (64 lowercase hex chars) |
| Optional Sponge Hash | `SHA3-256` / `SHA-384` | NIST FIPS 202 / FIPS 180-4 | 128-bit / 192-bit PQ collision resistance |
| Post-Quantum KEM (default) | `ML-KEM-768` | NIST FIPS 203 | NIST Level 3 |
| Post-Quantum KEM (CNSA 2.0) | `ML-KEM-1024` | NIST FIPS 203 | NIST Level 5 |
| Hybrid KEM (default) | `P384-ML-KEM-768` | NIST SP 800-56A + SP 800-227 + FIPS 203 | Level 3 PQ + 192-bit classical ECDH |
| Hybrid KEM (CNSA 2.0) | `P384-ML-KEM-1024` | NIST SP 800-56A + SP 800-227 + FIPS 203 | Level 5 PQ + 192-bit classical ECDH |
| Post-Quantum Signature (default) | `ML-DSA-65` | NIST FIPS 204 | NIST Level 3 |
| Post-Quantum Signature (CNSA 2.0) | `ML-DSA-87` | NIST FIPS 204 | NIST Level 5 |

---

## 2. Base Encoding Rules

- **`b64u(bytes)`**: RFC 4648 Section 5 URL-safe Base64 **without** `=` padding (`+` -> `-`, `/` -> `_`).
- **`b64u_decode(str)`**: Accepts unpadded or padded URL-safe Base64; MUST reject invalid characters.
- **PEM**: Standard RFC 7468 `-----BEGIN PUBLIC KEY-----` (SPKI DER) and `-----BEGIN PRIVATE KEY-----` (PKCS#8 DER), 64-char line wraps, `\n` line endings.

---

## 3. Normative ASN.1 Key Formats (SPKI & Seed-Only PKCS#8)

All PQC public keys are exported as ASN.1 `SubjectPublicKeyInfo` (SPKI) and all PQC private
keys are exported using the compact IETF LAMPS seed-only `PrivateKeyInfo` (PKCS#8) format
(RFC 9935 / FIPS 203 & 204 `seed` choice `[0] IMPLICIT OCTET STRING`):

| Algorithm | OID | SPKI DER Header (22B hex) | Raw Pub | Total SPKI | PKCS#8 Seed Header (22B hex) | Raw Seed | Total PKCS#8 | Ciphertext / Signature |
|---|---|---|---|---|---|---|---|---|
| `ML-KEM-768` | `2.16.840.1.101.3.4.4.2` | `308204b2300b0609608648016503040402038204a100` | 1184 B | 1206 B | `3054020100300b060960864801650304040204428040` | 64 B | 86 B | CT: 1088 B, SS: 32 B |
| `ML-KEM-1024` | `2.16.840.1.101.3.4.4.3` | `30820632300b06096086480165030404030382062100` | 1568 B | 1590 B | `3054020100300b060960864801650304040304428040` | 64 B | 86 B | CT: 1568 B, SS: 32 B |
| `ML-DSA-65` | `2.16.840.1.101.3.4.3.18` | `308207b2300b0609608648016503040312038207a100` | 1952 B | 1974 B | `3034020100300b060960864801650304031204228020` | 32 B | 54 B | Sig: 3309 B |
| `ML-DSA-87` | `2.16.840.1.101.3.4.3.19` | `30820a32300b060960864801650304031303820a2100` | 2592 B | 2614 B | `3034020100300b060960864801650304031304228020` | 32 B | 54 B | Sig: 4627 B |

Classical `P-384` (`secp384r1`, OID `1.3.132.0.34`):
- **SPKI DER**: 120 bytes (`23`-byte fixed header `3076301006072a8648ce3d020106052b81040022036200` + `97`-byte uncompressed SEC1 point `0x04 || X[48] || Y[48]`).
- **PKCS#8 DER**: Standard RFC 5958 / RFC 5915 `ECPrivateKey` wrapped in `PrivateKeyInfo` (`PEM`).
- **ECDH raw shared secret**: 48-byte big-endian X-coordinate of the agreed curve point (`Z`).

### Hybrid Key Bundle (JSON)

Public bundle:
```json
{
  "version": 1,
  "algorithm": "P384-ML-KEM-768",
  "mlkem_algorithm": "ML-KEM-768",
  "ec_curve": "P-384",
  "mlkem_public_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
  "ec_public_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
}
```
Private bundle adds `"mlkem_private_pem"` and `"ec_private_pem"`.

---

## 4. Key Normalization (Symmetric)

`normalize_key(raw)`:
1. If raw binary length is exactly 32 bytes, return as-is.
2. If trimmed UTF-8 string matches `^[0-9a-fA-F]{64}$`, decode hex to 32 bytes.
3. If trimmed UTF-8 string is valid standard or URL-safe Base64 decoding to 32 bytes, return decoded bytes.
4. Otherwise derive 32 bytes via `HKDF-SHA-384(ikm = utf8(trimmed), salt = b"", info = b"PQC-SYM-KEY:v1", len = 32)`.

---

## 5. Wire Token Formats

### 5.1 Symmetric Authenticated Encryption (`PQENC:v1`)
```
PQENC:v1:<b64u(nonce[12] || tag[16] || ciphertext)>
```
- **Cipher**: `AES-256-GCM` with freshly generated 12-byte CSPRNG `nonce` and 16-byte authentication `tag`.
- **AAD**: Exact caller-supplied `aad` bytes (default empty `b""`).
- **Security**: NEVER reuse a `(key, nonce)` pair. Decryption MUST fail closed on authentication failure.

### 5.2 Quantum-Safe Blind Index (`PQBIDX:v1`)
```
PQBIDX:v1:<64 lowercase hex chars>
```
- **Normalization**: `value_norm = utf8(lowercase(trim(value)))`
- **Subkey**: `idx_key = HKDF-SHA-384(ikm = master_key[32], salt = b"", info = b"PQBIDX:v1:" || utf8(context), len = 48)`
- **Tag**: First 32 bytes (64 lowercase hex chars) of `HMAC-SHA-384(key = idx_key, msg = value_norm)`.
- Uses domain separation so the blind-index key is cryptographically independent from the AES-256-GCM encryption key.

### 5.3 Pure ML-KEM Envelope Encryption (`PQKEM:v1`)
```
PQKEM:v1:<alg>:<b64u(salt[32])>:<b64u(kem_ct)>:<b64u(nonce[12])>:<b64u(tag[16])>:<b64u(ciphertext)>
```
Where `<alg>` is `ML-KEM-768` or `ML-KEM-1024`:
1. `(kem_ct, shared_secret[32]) = ML-KEM.Encaps(recipient_spki)`
2. `salt = CSPRNG(32)`, `nonce = CSPRNG(12)`
3. `info = utf8("PQKEM:v1:" + alg)`
4. `aes_key[32] = HKDF-SHA-384(ikm = shared_secret, salt = salt, info = info, len = 32)`
5. `bound_aad = utf8("PQKEM:v1:" + alg + ":") || salt || kem_ct || SHA-384(user_aad)`
6. `(ciphertext, tag[16]) = AES-256-GCM.Encrypt(aes_key, nonce, plaintext, bound_aad)`

Binding `alg`, `salt`, `kem_ct`, and `SHA-384(user_aad)` inside `bound_aad` prevents algorithm substitution, salt tampering, and ciphertext swapping.

### 5.4 Hybrid `P-384 + ML-KEM` Envelope Encryption (`PQHYB:v1`)
```
PQHYB:v1:<alg>:<b64u(salt[32])>:<b64u(eph_ec_pub_uncompressed[97])>:<b64u(kem_ct)>:<b64u(nonce[12])>:<b64u(tag[16])>:<b64u(ciphertext)>
```
Where `<alg>` is `P384-ML-KEM-768` or `P384-ML-KEM-1024`:
1. `(kem_ct, mlkem_ss[32]) = ML-KEM.Encaps(recipient.mlkem_public_pem)`
2. Generate ephemeral `P-384` key pair `(eph_priv, eph_pub_97)`. Extract recipient `rcpt_pub_97` from `recipient.ec_public_pem` (last 97 bytes of 120-byte SPKI DER, validating leading `0x04`).
3. `ec_ss[48] = ECDH-P384(eph_priv, recipient.ec_public_pem)`
4. `salt = CSPRNG(32)`, `nonce = CSPRNG(12)`
5. `ikm[80] = mlkem_ss[32] || ec_ss[48]`
6. `info = utf8("PQHYB:v1:" + alg + ":") || SHA-384(eph_pub_97 || rcpt_pub_97 || kem_ct)` *(pre-hashed to stay well under OpenSSL/Node.js's 1024-byte HKDF `info` limit while preserving 192-bit PQ collision binding)*
7. `aes_key[32] = HKDF-SHA-384(ikm = ikm, salt = salt, info = info, len = 32)`
8. `bound_aad = utf8("PQHYB:v1:" + alg + ":") || salt || eph_pub_97 || kem_ct || SHA-384(user_aad)`
9. `(ciphertext, tag[16]) = AES-256-GCM.Encrypt(aes_key, nonce, plaintext, bound_aad)`

Follows the NIST SP 800-227 / IETF hybrid KEM combiner construction: confidentiality holds as long as **either** `ML-KEM` **or** `P-384` remains unbroken.

### 5.5 ML-DSA Digital Signatures (`PQSIG:v1`)
```
PQSIG:v1:<alg>:<b64u(signature)>
```
Where `<alg>` is `ML-DSA-65` or `ML-DSA-87`, using **pure ML-DSA** (FIPS 204 Algorithm 2/3, empty context `""`).

### 5.6 Sign-Then-Seal Authenticated Envelope (`PQENV:v1`)
JSON payload encrypted inside `PQKEM:v1` or `PQHYB:v1`:
```json
{
  "v": 1,
  "pt": "<b64u(plaintext)>",
  "sig": "PQSIG:v1:ML-DSA-65:<b64u(signature)>"
}
```
The signature is computed over the domain-separated transcript:
```
utf8("PQENV:v1:") || SHA-384(user_aad) || plaintext
```
On open, implementations MUST decrypt first (verifying AEAD tag), parse JSON, and verify the ML-DSA signature over the exact transcript before returning plaintext (encrypt-signed-payload prevents plaintext signature oracle leaks and binds AAD to the signer's intent).
