//! Quantum-Safe Cryptography Library for Rust (SPEC v1)
//!
//! Interoperates bit-for-bit with the Python, Node.js, PHP, C# (.NET 10), Java (JDK 24+),
//! PowerShell, and Bash implementations in `quantum_safe_crypto/`:
//!   - [`SymmetricCipher`]   : AES-256-GCM (`PQENC:v1`), HKDF-SHA-384, HMAC-SHA-384 (`PQBIDX:v1`)
//!   - [`MlKemCipher`]       : NIST FIPS 203 `ML-KEM-768` / `ML-KEM-1024` (`PQKEM:v1`)
//!   - [`HybridKemCipher`]   : Defense-in-depth `P384-ML-KEM-768` / `P384-ML-KEM-1024` (`PQHYB:v1`)
//!   - [`MlDsaSigner`]       : NIST FIPS 204 `ML-DSA-65` / `ML-DSA-87` (`PQSIG:v1`)
//!   - [`QuantumSafeCrypto`] : Unified facade including sign-then-seal envelopes (`PQENV:v1`)

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64U},
    Engine as _,
};
use fips203::{
    ml_kem_1024, ml_kem_768,
    traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes},
};
use fips204::{
    ml_dsa_65, ml_dsa_87,
    traits::{SerDes as DsaSerDes, Signer, Verifier},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p384::{
    ecdh::diffie_hellman,
    elliptic_curve::sec1::ToEncodedPoint,
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding},
    PublicKey as P384PublicKey, SecretKey as P384SecretKey,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use sha3::Sha3_256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

type HmacSha384 = Hmac<Sha384>;

pub const PQENC_PREFIX: &str = "PQENC:v1:";
pub const PQBIDX_PREFIX: &str = "PQBIDX:v1:";
pub const PQKEM_PREFIX: &str = "PQKEM:v1:";
pub const PQHYB_PREFIX: &str = "PQHYB:v1:";
pub const PQSIG_PREFIX: &str = "PQSIG:v1:";

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 32;
const P384_POINT_LEN: usize = 97;

// Normative 22-byte ASN.1 DER headers matching SPEC.md Section 3
const MLKEM768_SPKI_HDR: [u8; 22] = [
    0x30, 0x82, 0x04, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x04, 0x02, 0x03, 0x82, 0x04, 0xa1, 0x00,
];
const MLKEM768_PKCS8_SEED_HDR: [u8; 22] = [
    0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x04, 0x02, 0x04, 0x42, 0x80, 0x40,
];
const MLKEM1024_SPKI_HDR: [u8; 22] = [
    0x30, 0x82, 0x06, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x04, 0x03, 0x03, 0x82, 0x06, 0x21, 0x00,
];
const MLKEM1024_PKCS8_SEED_HDR: [u8; 22] = [
    0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x04, 0x03, 0x04, 0x42, 0x80, 0x40,
];
const MLDSA65_SPKI_HDR: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
const MLDSA65_PKCS8_SEED_HDR: [u8; 22] = [
    0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x03, 0x12, 0x04, 0x22, 0x80, 0x20,
];
const MLDSA87_SPKI_HDR: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x03, 0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
];
const MLDSA87_PKCS8_SEED_HDR: [u8; 22] = [
    0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x03, 0x13, 0x04, 0x22, 0x80, 0x20,
];

#[derive(Debug, Error)]
pub enum QuantumSafeCryptoError {
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("invalid key format: {0}")]
    InvalidKey(String),
    #[error("invalid token format: {0}")]
    InvalidToken(String),
    #[error("invalid base64url encoding: {0}")]
    InvalidEncoding(String),
    #[error("cryptographic operation failed: {0}")]
    CryptoFailure(String),
    #[error("signature verification failed")]
    InvalidSignature,
}

pub type Result<T> = std::result::Result<T, QuantumSafeCryptoError>;

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn b64u_encode(data: &[u8]) -> String {
    B64U.encode(data)
}

pub fn b64u_decode(text: &str) -> Result<Vec<u8>> {
    let s = text.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
    {
        return Err(QuantumSafeCryptoError::InvalidEncoding(
            "invalid base64url characters".into(),
        ));
    }
    B64U.decode(s.trim_end_matches('='))
        .map_err(|e| QuantumSafeCryptoError::InvalidEncoding(e.to_string()))
}

fn der_to_pem(der: &[u8], label: &str) -> String {
    let b64 = B64_STD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----BEGIN ") && !l.starts_with("-----END "))
        .collect();
    if body.is_empty() {
        return Err(QuantumSafeCryptoError::InvalidKey("empty PEM body".into()));
    }
    B64_STD
        .decode(body)
        .map_err(|e| QuantumSafeCryptoError::InvalidKey(format!("invalid PEM base64: {e}")))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPair {
    pub algorithm: String,
    pub public_key_pem: String,
    pub private_key_pem: String,
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        self.private_key_pem.zeroize();
    }
}

#[derive(Debug, Clone)]
pub struct KemEncapsulation {
    pub algorithm: String,
    pub ciphertext: Vec<u8>,
    pub shared_secret: Zeroizing<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridKeyPair {
    pub version: u32,
    pub algorithm: String,
    pub mlkem_algorithm: String,
    pub ec_curve: String,
    pub mlkem_public_pem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mlkem_private_pem: Option<String>,
    pub ec_public_pem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ec_private_pem: Option<String>,
}

impl Drop for HybridKeyPair {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.mlkem_private_pem {
            s.zeroize();
        }
        if let Some(ref mut s) = self.ec_private_pem {
            s.zeroize();
        }
    }
}

impl HybridKeyPair {
    pub fn public_bundle_json(&self) -> Result<String> {
        let pub_only = HybridKeyPair {
            version: 1,
            algorithm: self.algorithm.clone(),
            mlkem_algorithm: self.mlkem_algorithm.clone(),
            ec_curve: "P-384".into(),
            mlkem_public_pem: self.mlkem_public_pem.clone(),
            mlkem_private_pem: None,
            ec_public_pem: self.ec_public_pem.clone(),
            ec_private_pem: None,
        };
        serde_json::to_string(&pub_only)
            .map_err(|e| QuantumSafeCryptoError::InvalidKey(e.to_string()))
    }

    pub fn private_bundle_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|e| QuantumSafeCryptoError::InvalidKey(e.to_string()))
    }

    pub fn from_bundle_json(json: &str) -> Result<Self> {
        let parsed: Self = serde_json::from_str(json)
            .map_err(|e| QuantumSafeCryptoError::InvalidKey(e.to_string()))?;
        let expected_mlkem = match parsed.algorithm.as_str() {
            "P384-ML-KEM-768" => "ML-KEM-768",
            "P384-ML-KEM-1024" => "ML-KEM-1024",
            other => return Err(QuantumSafeCryptoError::UnsupportedAlgorithm(other.into())),
        };
        if parsed.mlkem_algorithm != expected_mlkem {
            return Err(QuantumSafeCryptoError::InvalidKey(
                "hybrid bundle mlkem_algorithm mismatch".into(),
            ));
        }
        Ok(parsed)
    }
}

/// Quantum-safe symmetric primitives (`AES-256-GCM`, `HKDF-SHA-384`, `HMAC-SHA-384`).
pub struct SymmetricCipher;

impl SymmetricCipher {
    pub fn generate_key() -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(random_bytes::<KEY_LEN>())
    }

    pub fn generate_key_hex() -> String {
        hex::encode(*Self::generate_key())
    }

    pub fn derive_key(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Result<Zeroizing<Vec<u8>>> {
        if length == 0 || length > 255 * 48 {
            return Err(QuantumSafeCryptoError::CryptoFailure(format!(
                "invalid HKDF-SHA-384 length: {length}"
            )));
        }
        let opt_salt = if salt.is_empty() { None } else { Some(salt) };
        let hk = Hkdf::<Sha384>::new(opt_salt, ikm);
        let mut okm = Zeroizing::new(vec![0u8; length]);
        hk.expand(info, &mut okm)
            .map_err(|_| QuantumSafeCryptoError::CryptoFailure("HKDF expand failed".into()))?;
        Ok(okm)
    }

    pub fn normalize_key_bytes(raw: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        if raw.len() == KEY_LEN {
            let mut out = Zeroizing::new([0u8; KEY_LEN]);
            out.copy_from_slice(raw);
            return Ok(out);
        }
        let s = std::str::from_utf8(raw)
            .map_err(|_| QuantumSafeCryptoError::InvalidKey("non-UTF-8 symmetric key".into()))?;
        Self::normalize_key_str(s)
    }

    pub fn normalize_key_str(raw: &str) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(QuantumSafeCryptoError::InvalidKey("symmetric key cannot be empty".into()));
        }
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let dec = hex::decode(trimmed)
                .map_err(|e| QuantumSafeCryptoError::InvalidKey(e.to_string()))?;
            let mut out = Zeroizing::new([0u8; KEY_LEN]);
            out.copy_from_slice(&dec);
            return Ok(out);
        }
        if (trimmed.len() == 43 || trimmed.len() == 44)
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
        {
            let std_s = trimmed.replace('-', "+").replace('_', "/");
            let pad = (4 - (std_s.len() % 4)) % 4;
            let padded = format!("{std_s}{}", "=".repeat(pad));
            if let Ok(dec) = B64_STD.decode(padded) {
                if dec.len() == KEY_LEN {
                    let mut out = Zeroizing::new([0u8; KEY_LEN]);
                    out.copy_from_slice(&dec);
                    return Ok(out);
                }
            }
        }
        let derived = Self::derive_key(trimmed.as_bytes(), &[], b"PQC-SYM-KEY:v1", KEY_LEN)?;
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        out.copy_from_slice(&derived);
        Ok(out)
    }

    pub fn sha384(data: &[u8]) -> [u8; 48] {
        let mut h = Sha384::new();
        h.update(data);
        h.finalize().into()
    }

    pub fn sha3_256(data: &[u8]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(data);
        h.finalize().into()
    }

    pub fn constant_time_equals(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        bool::from(a.ct_eq(b))
    }

    pub fn encrypt_raw(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<([u8; NONCE_LEN], [u8; TAG_LEN], Vec<u8>)> {
        let k = Self::normalize_key_bytes(key)?;
        let nonce_bytes = random_bytes::<NONCE_LEN>();
        let cipher = Aes256Gcm::new_from_slice(&*k)
            .map_err(|e| QuantumSafeCryptoError::CryptoFailure(e.to_string()))?;
        let ct_tag = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: plaintext, aad })
            .map_err(|_| QuantumSafeCryptoError::CryptoFailure("AES-256-GCM encryption failed".into()))?;
        let split = ct_tag.len() - TAG_LEN;
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&ct_tag[split..]);
        Ok((nonce_bytes, tag, ct_tag[..split].to_vec()))
    }

    pub fn decrypt_raw(key: &[u8], nonce: &[u8], tag: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if nonce.len() != NONCE_LEN || tag.len() != TAG_LEN {
            return Err(QuantumSafeCryptoError::InvalidToken(
                "invalid AES-256-GCM nonce or tag length".into(),
            ));
        }
        let k = Self::normalize_key_bytes(key)?;
        let cipher = Aes256Gcm::new_from_slice(&*k)
            .map_err(|e| QuantumSafeCryptoError::CryptoFailure(e.to_string()))?;
        let mut combined = Vec::with_capacity(ciphertext.len() + TAG_LEN);
        combined.extend_from_slice(ciphertext);
        combined.extend_from_slice(tag);
        cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: &combined, aad })
            .map_err(|_| {
                QuantumSafeCryptoError::CryptoFailure(
                    "AES-256-GCM authentication tag verification failed".into(),
                )
            })
    }

    pub fn encrypt(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<String> {
        let (nonce, tag, ct) = Self::encrypt_raw(key, plaintext, aad)?;
        let mut packed = Vec::with_capacity(NONCE_LEN + TAG_LEN + ct.len());
        packed.extend_from_slice(&nonce);
        packed.extend_from_slice(&tag);
        packed.extend_from_slice(&ct);
        Ok(format!("{PQENC_PREFIX}{}", b64u_encode(&packed)))
    }

    pub fn decrypt(key: &[u8], token: &str, aad: &[u8]) -> Result<Vec<u8>> {
        let rest = token
            .strip_prefix(PQENC_PREFIX)
            .ok_or_else(|| QuantumSafeCryptoError::InvalidToken("missing PQENC:v1: prefix".into()))?;
        let raw = b64u_decode(rest)?;
        if raw.len() < NONCE_LEN + TAG_LEN {
            return Err(QuantumSafeCryptoError::InvalidToken("truncated PQENC:v1 token".into()));
        }
        Self::decrypt_raw(key, &raw[..NONCE_LEN], &raw[NONCE_LEN..NONCE_LEN + TAG_LEN], &raw[NONCE_LEN + TAG_LEN..], aad)
    }

    pub fn blind_index(key: &[u8], value: &str, context: &str) -> Result<String> {
        let master = Self::normalize_key_bytes(key)?;
        let info = format!("PQBIDX:v1:{context}");
        let idx_key = Self::derive_key(&*master, &[], info.as_bytes(), 48)?;
        let norm = value.trim().to_lowercase();
        let mut mac = <HmacSha384 as Mac>::new_from_slice(&idx_key)
            .map_err(|e| QuantumSafeCryptoError::CryptoFailure(e.to_string()))?;
        mac.update(norm.as_bytes());
        let tag = mac.finalize().into_bytes();
        Ok(format!("{PQBIDX_PREFIX}{}", hex::encode(&tag[..32])))
    }
}

/// NIST FIPS 203 `ML-KEM-768` / `ML-KEM-1024` key encapsulation and envelope encryption (`PQKEM:v1`).
pub struct MlKemCipher;

impl MlKemCipher {
    pub fn generate_keypair(algorithm: &str) -> Result<KeyPair> {
        let mut d = Zeroizing::new(random_bytes::<32>());
        let mut z = Zeroizing::new(random_bytes::<32>());
        let mut seed = Zeroizing::new([0u8; 64]);
        seed[..32].copy_from_slice(&*d);
        seed[32..].copy_from_slice(&*z);
        d.zeroize();
        z.zeroize();

        let (spki_hdr, pkcs8_hdr, raw_pub): (&[u8], &[u8], Vec<u8>) = match algorithm {
            "ML-KEM-768" => {
                let d_arr: [u8; 32] = seed[..32].try_into().unwrap();
                let z_arr: [u8; 32] = seed[32..].try_into().unwrap();
                let (ek, _dk) = ml_kem_768::KG::keygen_from_seed(d_arr, z_arr);
                (&MLKEM768_SPKI_HDR, &MLKEM768_PKCS8_SEED_HDR, ek.into_bytes().to_vec())
            }
            "ML-KEM-1024" => {
                let d_arr: [u8; 32] = seed[..32].try_into().unwrap();
                let z_arr: [u8; 32] = seed[32..].try_into().unwrap();
                let (ek, _dk) = ml_kem_1024::KG::keygen_from_seed(d_arr, z_arr);
                (&MLKEM1024_SPKI_HDR, &MLKEM1024_PKCS8_SEED_HDR, ek.into_bytes().to_vec())
            }
            other => return Err(QuantumSafeCryptoError::UnsupportedAlgorithm(other.into())),
        };

        let mut spki = Vec::with_capacity(spki_hdr.len() + raw_pub.len());
        spki.extend_from_slice(spki_hdr);
        spki.extend_from_slice(&raw_pub);

        let mut pkcs8 = Zeroizing::new(Vec::with_capacity(pkcs8_hdr.len() + 64));
        pkcs8.extend_from_slice(pkcs8_hdr);
        pkcs8.extend_from_slice(&*seed);

        Ok(KeyPair {
            algorithm: algorithm.into(),
            public_key_pem: der_to_pem(&spki, "PUBLIC KEY"),
            private_key_pem: der_to_pem(&pkcs8, "PRIVATE KEY"),
        })
    }

    pub fn encapsulate(public_key_pem: &str) -> Result<KemEncapsulation> {
        let der = pem_to_der(public_key_pem)?;
        if der.len() == 22 + 1184 && der.starts_with(&MLKEM768_SPKI_HDR) {
            let raw: [u8; 1184] = der[22..].try_into().unwrap();
            let ek = ml_kem_768::EncapsKey::try_from_bytes(raw)
                .map_err(|e| QuantumSafeCryptoError::InvalidKey(e.into()))?;
            let (ss, ct) = ek
                .try_encaps()
                .map_err(|e| QuantumSafeCryptoError::CryptoFailure(e.into()))?;
            return Ok(KemEncapsulation {
                algorithm: "ML-KEM-768".into(),
                ciphertext: ct.into_bytes().to_vec(),
                shared_secret: Zeroizing::new(ss.into_bytes()),
            });
        }
        if der.len() == 22 + 1568 && der.starts_with(&MLKEM1024_SPKI_HDR) {
            let raw: [u8; 1568] = der[22..].try_into().unwrap();
            let ek = ml_kem_1024::EncapsKey::try_from_bytes(raw)
                .map_err(|e| QuantumSafeCryptoError::InvalidKey(e.into()))?;
            let (ss, ct) = ek
                .try_encaps()
                .map_err(|e| QuantumSafeCryptoError::CryptoFailure(e.into()))?;
            return Ok(KemEncapsulation {
                algorithm: "ML-KEM-1024".into(),
                ciphertext: ct.into_bytes().to_vec(),
                shared_secret: Zeroizing::new(ss.into_bytes()),
            });
        }
        Err(QuantumSafeCryptoError::InvalidKey(
            "expected ML-KEM-768 or ML-KEM-1024 SPKI public key".into(),
        ))
    }

    pub fn decapsulate(private_key_pem: &str, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let der = Zeroizing::new(pem_to_der(private_key_pem)?);
        if der.len() == 22 + 64 && der.starts_with(&MLKEM768_PKCS8_SEED_HDR) {
            let ct_arr: [u8; 1088] = ciphertext
                .try_into()
                .map_err(|_| QuantumSafeCryptoError::InvalidToken("invalid ML-KEM-768 ct length".into()))?;
            let d: [u8; 32] = der[22..54].try_into().unwrap();
            let z: [u8; 32] = der[54..86].try_into().unwrap();
            let (_ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
            let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
                .map_err(|e| QuantumSafeCryptoError::InvalidToken(e.into()))?;
            let ss = dk
                .try_decaps(&ct)
                .map_err(|e| QuantumSafeCryptoError::CryptoFailure(e.into()))?;
            return Ok(Zeroizing::new(ss.into_bytes()));
        }
        if der.len() == 22 + 64 && der.starts_with(&MLKEM1024_PKCS8_SEED_HDR) {
            let ct_arr: [u8; 1568] = ciphertext
                .try_into()
                .map_err(|_| QuantumSafeCryptoError::InvalidToken("invalid ML-KEM-1024 ct length".into()))?;
            let d: [u8; 32] = der[22..54].try_into().unwrap();
            let z: [u8; 32] = der[54..86].try_into().unwrap();
            let (_ek, dk) = ml_kem_1024::KG::keygen_from_seed(d, z);
            let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
                .map_err(|e| QuantumSafeCryptoError::InvalidToken(e.into()))?;
            let ss = dk
                .try_decaps(&ct)
                .map_err(|e| QuantumSafeCryptoError::CryptoFailure(e.into()))?;
            return Ok(Zeroizing::new(ss.into_bytes()));
        }
        Err(QuantumSafeCryptoError::InvalidKey(
            "expected ML-KEM-768 or ML-KEM-1024 seed-only PKCS#8 private key".into(),
        ))
    }

    pub fn seal(public_key_pem: &str, plaintext: &[u8], aad: &[u8]) -> Result<String> {
        let encap = Self::encapsulate(public_key_pem)?;
        let salt = random_bytes::<SALT_LEN>();
        let info = format!("PQKEM:v1:{}", encap.algorithm);
        let aes_key = SymmetricCipher::derive_key(&*encap.shared_secret, &salt, info.as_bytes(), KEY_LEN)?;
        let mut bound_aad = Vec::new();
        bound_aad.extend_from_slice(format!("PQKEM:v1:{}:", encap.algorithm).as_bytes());
        bound_aad.extend_from_slice(&salt);
        bound_aad.extend_from_slice(&encap.ciphertext);
        bound_aad.extend_from_slice(&SymmetricCipher::sha384(aad));
        let (nonce, tag, ct) = SymmetricCipher::encrypt_raw(&aes_key, plaintext, &bound_aad)?;
        Ok(format!(
            "PQKEM:v1:{}:{}:{}:{}:{}:{}",
            encap.algorithm,
            b64u_encode(&salt),
            b64u_encode(&encap.ciphertext),
            b64u_encode(&nonce),
            b64u_encode(&tag),
            b64u_encode(&ct),
        ))
    }

    pub fn open(private_key_pem: &str, token: &str, aad: &[u8]) -> Result<Vec<u8>> {
        let parts: Vec<&str> = token.split(':').collect();
        if parts.len() != 8 || parts[0] != "PQKEM" || parts[1] != "v1" {
            return Err(QuantumSafeCryptoError::InvalidToken("invalid PQKEM:v1 token format".into()));
        }
        let alg = parts[2];
        let expected_ct = match alg {
            "ML-KEM-768" => 1088,
            "ML-KEM-1024" => 1568,
            other => return Err(QuantumSafeCryptoError::UnsupportedAlgorithm(other.into())),
        };
        let salt = b64u_decode(parts[3])?;
        let kem_ct = b64u_decode(parts[4])?;
        let nonce = b64u_decode(parts[5])?;
        let tag = b64u_decode(parts[6])?;
        let ct = b64u_decode(parts[7])?;
        if salt.len() != SALT_LEN || kem_ct.len() != expected_ct {
            return Err(QuantumSafeCryptoError::InvalidToken("invalid PQKEM:v1 lengths".into()));
        }
        let ss = Self::decapsulate(private_key_pem, &kem_ct)?;
        let info = format!("PQKEM:v1:{alg}");
        let aes_key = SymmetricCipher::derive_key(&*ss, &salt, info.as_bytes(), KEY_LEN)?;
        let mut bound_aad = Vec::new();
        bound_aad.extend_from_slice(format!("PQKEM:v1:{alg}:").as_bytes());
        bound_aad.extend_from_slice(&salt);
        bound_aad.extend_from_slice(&kem_ct);
        bound_aad.extend_from_slice(&SymmetricCipher::sha384(aad));
        SymmetricCipher::decrypt_raw(&aes_key, &nonce, &tag, &ct, &bound_aad)
    }
}

/// Defense-in-depth Hybrid `P-384 + ML-KEM` envelope encryption (`PQHYB:v1`).
pub struct HybridKemCipher;

impl HybridKemCipher {
    pub fn generate_keypair(algorithm: &str) -> Result<HybridKeyPair> {
        let mlkem_alg = match algorithm {
            "P384-ML-KEM-768" => "ML-KEM-768",
            "P384-ML-KEM-1024" => "ML-KEM-1024",
            other => return Err(QuantumSafeCryptoError::UnsupportedAlgorithm(other.into())),
        };
        let pq = MlKemCipher::generate_keypair(mlkem_alg)?;
        let ec_sk = P384SecretKey::random(&mut OsRng);
        let ec_pk_pem = ec_sk
            .public_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| QuantumSafeCryptoError::CryptoFailure(e.to_string()))?;
        let ec_sk_pem = ec_sk
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| QuantumSafeCryptoError::CryptoFailure(e.to_string()))?;

        Ok(HybridKeyPair {
            version: 1,
            algorithm: algorithm.into(),
            mlkem_algorithm: mlkem_alg.into(),
            ec_curve: "P-384".into(),
            mlkem_public_pem: pq.public_key_pem.clone(),
            mlkem_private_pem: Some(pq.private_key_pem.clone()),
            ec_public_pem: ec_pk_pem,
            ec_private_pem: Some(ec_sk_pem.to_string()),
        })
    }

    pub fn seal(recipient_bundle_json: &str, plaintext: &[u8], aad: &[u8]) -> Result<String> {
        let b = HybridKeyPair::from_bundle_json(recipient_bundle_json)?;
        let rcpt_ec_pk = P384PublicKey::from_public_key_pem(&b.ec_public_pem)
            .map_err(|e| QuantumSafeCryptoError::InvalidKey(e.to_string()))?;
        let rcpt_ep = rcpt_ec_pk.to_encoded_point(false);
        let rcpt_pub_97 = rcpt_ep.as_bytes();
        if rcpt_pub_97.len() != P384_POINT_LEN || rcpt_pub_97[0] != 0x04 {
            return Err(QuantumSafeCryptoError::InvalidKey("invalid P-384 point".into()));
        }

        let encap = MlKemCipher::encapsulate(&b.mlkem_public_pem)?;
        if encap.algorithm != b.mlkem_algorithm {
            return Err(QuantumSafeCryptoError::InvalidKey("ML-KEM algorithm mismatch".into()));
        }

        let eph_sk = P384SecretKey::random(&mut OsRng);
        let eph_ep = eph_sk.public_key().to_encoded_point(false);
        let eph_pub_97 = eph_ep.as_bytes();
        let ec_shared = diffie_hellman(eph_sk.to_nonzero_scalar(), rcpt_ec_pk.as_affine());

        let salt = random_bytes::<SALT_LEN>();
        let mut ikm = Zeroizing::new(Vec::with_capacity(80));
        ikm.extend_from_slice(&*encap.shared_secret);
        ikm.extend_from_slice(ec_shared.raw_secret_bytes());

        let mut ctx_bytes = Vec::with_capacity(eph_pub_97.len() + rcpt_pub_97.len() + encap.ciphertext.len());
        ctx_bytes.extend_from_slice(eph_pub_97);
        ctx_bytes.extend_from_slice(rcpt_pub_97);
        ctx_bytes.extend_from_slice(&encap.ciphertext);
        let mut info = Vec::new();
        info.extend_from_slice(format!("PQHYB:v1:{}:", b.algorithm).as_bytes());
        info.extend_from_slice(&SymmetricCipher::sha384(&ctx_bytes));

        let aes_key = SymmetricCipher::derive_key(&ikm, &salt, &info, KEY_LEN)?;
        let mut bound_aad = Vec::new();
        bound_aad.extend_from_slice(format!("PQHYB:v1:{}:", b.algorithm).as_bytes());
        bound_aad.extend_from_slice(&salt);
        bound_aad.extend_from_slice(eph_pub_97);
        bound_aad.extend_from_slice(&encap.ciphertext);
        bound_aad.extend_from_slice(&SymmetricCipher::sha384(aad));

        let (nonce, tag, ct) = SymmetricCipher::encrypt_raw(&aes_key, plaintext, &bound_aad)?;
        Ok(format!(
            "PQHYB:v1:{}:{}:{}:{}:{}:{}:{}",
            b.algorithm,
            b64u_encode(&salt),
            b64u_encode(eph_pub_97),
            b64u_encode(&encap.ciphertext),
            b64u_encode(&nonce),
            b64u_encode(&tag),
            b64u_encode(&ct),
        ))
    }

    pub fn open(recipient_bundle_json: &str, token: &str, aad: &[u8]) -> Result<Vec<u8>> {
        let parts: Vec<&str> = token.split(':').collect();
        if parts.len() != 9 || parts[0] != "PQHYB" || parts[1] != "v1" {
            return Err(QuantumSafeCryptoError::InvalidToken("invalid PQHYB:v1 token format".into()));
        }
        let alg = parts[2];
        let b = HybridKeyPair::from_bundle_json(recipient_bundle_json)?;
        if b.algorithm != alg {
            return Err(QuantumSafeCryptoError::InvalidKey("hybrid algorithm mismatch".into()));
        }
        let mlkem_priv = b
            .mlkem_private_pem
            .as_deref()
            .ok_or_else(|| QuantumSafeCryptoError::InvalidKey("missing mlkem_private_pem".into()))?;
        let ec_priv = b
            .ec_private_pem
            .as_deref()
            .ok_or_else(|| QuantumSafeCryptoError::InvalidKey("missing ec_private_pem".into()))?;

        let salt = b64u_decode(parts[3])?;
        let eph_pub_97 = b64u_decode(parts[4])?;
        let kem_ct = b64u_decode(parts[5])?;
        let nonce = b64u_decode(parts[6])?;
        let tag = b64u_decode(parts[7])?;
        let ct = b64u_decode(parts[8])?;
        if salt.len() != SALT_LEN || eph_pub_97.len() != P384_POINT_LEN || eph_pub_97[0] != 0x04 {
            return Err(QuantumSafeCryptoError::InvalidToken("invalid PQHYB:v1 fields".into()));
        }

        let rcpt_ec_sk = P384SecretKey::from_pkcs8_pem(ec_priv)
            .map_err(|e| QuantumSafeCryptoError::InvalidKey(e.to_string()))?;
        let rcpt_ep = rcpt_ec_sk.public_key().to_encoded_point(false);
        let rcpt_pub_97 = rcpt_ep.as_bytes();
        let eph_ec_pk = P384PublicKey::from_sec1_bytes(&eph_pub_97)
            .map_err(|e| QuantumSafeCryptoError::InvalidToken(e.to_string()))?;

        let pq_ss = MlKemCipher::decapsulate(mlkem_priv, &kem_ct)?;
        let ec_shared = diffie_hellman(rcpt_ec_sk.to_nonzero_scalar(), eph_ec_pk.as_affine());

        let mut ikm = Zeroizing::new(Vec::with_capacity(80));
        ikm.extend_from_slice(&*pq_ss);
        ikm.extend_from_slice(ec_shared.raw_secret_bytes());

        let mut ctx_bytes = Vec::with_capacity(eph_pub_97.len() + rcpt_pub_97.len() + kem_ct.len());
        ctx_bytes.extend_from_slice(&eph_pub_97);
        ctx_bytes.extend_from_slice(rcpt_pub_97);
        ctx_bytes.extend_from_slice(&kem_ct);
        let mut info = Vec::new();
        info.extend_from_slice(format!("PQHYB:v1:{alg}:").as_bytes());
        info.extend_from_slice(&SymmetricCipher::sha384(&ctx_bytes));

        let aes_key = SymmetricCipher::derive_key(&ikm, &salt, &info, KEY_LEN)?;
        let mut bound_aad = Vec::new();
        bound_aad.extend_from_slice(format!("PQHYB:v1:{alg}:").as_bytes());
        bound_aad.extend_from_slice(&salt);
        bound_aad.extend_from_slice(&eph_pub_97);
        bound_aad.extend_from_slice(&kem_ct);
        bound_aad.extend_from_slice(&SymmetricCipher::sha384(aad));
        SymmetricCipher::decrypt_raw(&aes_key, &nonce, &tag, &ct, &bound_aad)
    }
}

/// NIST FIPS 204 `ML-DSA-65` / `ML-DSA-87` digital signatures (`PQSIG:v1`).
pub struct MlDsaSigner;

impl MlDsaSigner {
    pub fn generate_keypair(algorithm: &str) -> Result<KeyPair> {
        let seed = Zeroizing::new(random_bytes::<32>());
        let (spki_hdr, pkcs8_hdr, raw_pub): (&[u8], &[u8], Vec<u8>) = match algorithm {
            "ML-DSA-65" => {
                let (pk, _sk) = ml_dsa_65::kg_from_seed(&*seed);
                (&MLDSA65_SPKI_HDR, &MLDSA65_PKCS8_SEED_HDR, pk.into_bytes().to_vec())
            }
            "ML-DSA-87" => {
                let (pk, _sk) = ml_dsa_87::kg_from_seed(&*seed);
                (&MLDSA87_SPKI_HDR, &MLDSA87_PKCS8_SEED_HDR, pk.into_bytes().to_vec())
            }
            other => return Err(QuantumSafeCryptoError::UnsupportedAlgorithm(other.into())),
        };
        let mut spki = Vec::with_capacity(spki_hdr.len() + raw_pub.len());
        spki.extend_from_slice(spki_hdr);
        spki.extend_from_slice(&raw_pub);

        let mut pkcs8 = Zeroizing::new(Vec::with_capacity(pkcs8_hdr.len() + 32));
        pkcs8.extend_from_slice(pkcs8_hdr);
        pkcs8.extend_from_slice(&*seed);

        Ok(KeyPair {
            algorithm: algorithm.into(),
            public_key_pem: der_to_pem(&spki, "PUBLIC KEY"),
            private_key_pem: der_to_pem(&pkcs8, "PRIVATE KEY"),
        })
    }

    pub fn sign(private_key_pem: &str, message: &[u8]) -> Result<(String, Vec<u8>)> {
        let der = Zeroizing::new(pem_to_der(private_key_pem)?);
        if der.len() == 22 + 32 && der.starts_with(&MLDSA65_PKCS8_SEED_HDR) {
            let seed: [u8; 32] = der[22..54].try_into().unwrap();
            let (_pk, sk) = ml_dsa_65::kg_from_seed(&seed);
            let sig = sk
                .try_sign(message, &[])
                .map_err(|e| QuantumSafeCryptoError::CryptoFailure(e.into()))?;
            return Ok(("ML-DSA-65".into(), sig.to_vec()));
        }
        if der.len() == 22 + 32 && der.starts_with(&MLDSA87_PKCS8_SEED_HDR) {
            let seed: [u8; 32] = der[22..54].try_into().unwrap();
            let (_pk, sk) = ml_dsa_87::kg_from_seed(&seed);
            let sig = sk
                .try_sign(message, &[])
                .map_err(|e| QuantumSafeCryptoError::CryptoFailure(e.into()))?;
            return Ok(("ML-DSA-87".into(), sig.to_vec()));
        }
        Err(QuantumSafeCryptoError::InvalidKey(
            "expected ML-DSA-65 or ML-DSA-87 seed-only PKCS#8 private key".into(),
        ))
    }

    pub fn verify(public_key_pem: &str, message: &[u8], signature: &[u8]) -> bool {
        let Ok(der) = pem_to_der(public_key_pem) else {
            return false;
        };
        if der.len() == 22 + 1952 && der.starts_with(&MLDSA65_SPKI_HDR) {
            let Ok(sig_arr): std::result::Result<[u8; 3309], _> = signature.try_into() else {
                return false;
            };
            let raw: [u8; 1952] = der[22..].try_into().unwrap();
            return ml_dsa_65::PublicKey::try_from_bytes(raw)
                .map(|pk| pk.verify(message, &sig_arr, &[]))
                .unwrap_or(false);
        }
        if der.len() == 22 + 2592 && der.starts_with(&MLDSA87_SPKI_HDR) {
            let Ok(sig_arr): std::result::Result<[u8; 4627], _> = signature.try_into() else {
                return false;
            };
            let raw: [u8; 2592] = der[22..].try_into().unwrap();
            return ml_dsa_87::PublicKey::try_from_bytes(raw)
                .map(|pk| pk.verify(message, &sig_arr, &[]))
                .unwrap_or(false);
        }
        false
    }

    pub fn sign_token(private_key_pem: &str, message: &[u8]) -> Result<String> {
        let (alg, sig) = Self::sign(private_key_pem, message)?;
        Ok(format!("PQSIG:v1:{alg}:{}", b64u_encode(&sig)))
    }

    pub fn verify_token(public_key_pem: &str, message: &[u8], token: &str) -> bool {
        let parts: Vec<&str> = token.split(':').collect();
        if parts.len() != 4 || parts[0] != "PQSIG" || parts[1] != "v1" {
            return false;
        }
        let Ok(der) = pem_to_der(public_key_pem) else {
            return false;
        };
        let key_alg = if der.starts_with(&MLDSA65_SPKI_HDR) {
            "ML-DSA-65"
        } else if der.starts_with(&MLDSA87_SPKI_HDR) {
            "ML-DSA-87"
        } else {
            return false;
        };
        if key_alg != parts[2] {
            return false;
        }
        let Ok(sig) = b64u_decode(parts[3]) else {
            return false;
        };
        Self::verify(public_key_pem, message, &sig)
    }
}

#[derive(Serialize, Deserialize)]
struct EnvelopePayload {
    v: u32,
    pt: String,
    sig: String,
}

/// Unified high-level facade including sign-then-seal authenticated envelopes (`PQENV:v1`).
pub struct QuantumSafeCrypto {
    pub kem_algorithm: String,
    pub hybrid_algorithm: String,
    pub sig_algorithm: String,
}

impl Default for QuantumSafeCrypto {
    fn default() -> Self {
        Self {
            kem_algorithm: "ML-KEM-768".into(),
            hybrid_algorithm: "P384-ML-KEM-768".into(),
            sig_algorithm: "ML-DSA-65".into(),
        }
    }
}

impl QuantumSafeCrypto {
    pub fn new(kem_algorithm: &str, hybrid_algorithm: &str, sig_algorithm: &str) -> Result<Self> {
        if !matches!(kem_algorithm, "ML-KEM-768" | "ML-KEM-1024") {
            return Err(QuantumSafeCryptoError::UnsupportedAlgorithm(kem_algorithm.into()));
        }
        if !matches!(hybrid_algorithm, "P384-ML-KEM-768" | "P384-ML-KEM-1024") {
            return Err(QuantumSafeCryptoError::UnsupportedAlgorithm(hybrid_algorithm.into()));
        }
        if !matches!(sig_algorithm, "ML-DSA-65" | "ML-DSA-87") {
            return Err(QuantumSafeCryptoError::UnsupportedAlgorithm(sig_algorithm.into()));
        }
        Ok(Self {
            kem_algorithm: kem_algorithm.into(),
            hybrid_algorithm: hybrid_algorithm.into(),
            sig_algorithm: sig_algorithm.into(),
        })
    }

    fn envelope_transcript(plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + 48 + plaintext.len());
        out.extend_from_slice(b"PQENV:v1:");
        out.extend_from_slice(&SymmetricCipher::sha384(aad));
        out.extend_from_slice(plaintext);
        out
    }

    pub fn sign_and_seal(
        sender_sign_private_pem: &str,
        recipient_public_or_bundle: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<String> {
        let sig = MlDsaSigner::sign_token(
            sender_sign_private_pem,
            &Self::envelope_transcript(plaintext, aad),
        )?;
        let payload = serde_json::to_vec(&EnvelopePayload {
            v: 1,
            pt: b64u_encode(plaintext),
            sig,
        })
        .map_err(|e| QuantumSafeCryptoError::CryptoFailure(e.to_string()))?;

        if recipient_public_or_bundle.trim_start().starts_with('{') {
            HybridKemCipher::seal(recipient_public_or_bundle, &payload, aad)
        } else {
            MlKemCipher::seal(recipient_public_or_bundle, &payload, aad)
        }
    }

    pub fn open_and_verify(
        sender_sign_public_pem: &str,
        recipient_private_or_bundle: &str,
        token: &str,
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let raw = if token.starts_with(PQHYB_PREFIX) {
            HybridKemCipher::open(recipient_private_or_bundle, token, aad)?
        } else if token.starts_with(PQKEM_PREFIX) {
            MlKemCipher::open(recipient_private_or_bundle, token, aad)?
        } else {
            return Err(QuantumSafeCryptoError::InvalidToken(
                "unsupported envelope token prefix".into(),
            ));
        };
        let env: EnvelopePayload = serde_json::from_slice(&raw)
            .map_err(|e| QuantumSafeCryptoError::InvalidToken(e.to_string()))?;
        if env.v != 1 {
            return Err(QuantumSafeCryptoError::InvalidToken("invalid PQENV version".into()));
        }
        let pt = b64u_decode(&env.pt)?;
        if !MlDsaSigner::verify_token(sender_sign_public_pem, &Self::envelope_transcript(&pt, aad), &env.sig) {
            return Err(QuantumSafeCryptoError::InvalidSignature);
        }
        Ok(pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_roundtrip_and_tamper() {
        let key = SymmetricCipher::generate_key_hex();
        let tok = SymmetricCipher::encrypt(key.as_bytes(), b"quantum payload", b"aad=1").unwrap();
        assert!(tok.starts_with(PQENC_PREFIX));
        assert_eq!(
            SymmetricCipher::decrypt(key.as_bytes(), &tok, b"aad=1").unwrap(),
            b"quantum payload"
        );
        assert!(SymmetricCipher::decrypt(key.as_bytes(), &tok, b"aad=2").is_err());
        let i1 = SymmetricCipher::blind_index(key.as_bytes(), " Alice@Example.COM ", "email").unwrap();
        let i2 = SymmetricCipher::blind_index(key.as_bytes(), "alice@example.com", "email").unwrap();
        assert!(SymmetricCipher::constant_time_equals(i1.as_bytes(), i2.as_bytes()));
    }

    #[test]
    fn mlkem_and_hybrid_and_mldsa() {
        for alg in ["ML-KEM-768", "ML-KEM-1024"] {
            let kp = MlKemCipher::generate_keypair(alg).unwrap();
            let tok = MlKemCipher::seal(&kp.public_key_pem, b"secret", b"hdr").unwrap();
            assert_eq!(MlKemCipher::open(&kp.private_key_pem, &tok, b"hdr").unwrap(), b"secret");
            assert!(MlKemCipher::open(&kp.private_key_pem, &tok, b"bad").is_err());
        }
        for alg in ["P384-ML-KEM-768", "P384-ML-KEM-1024"] {
            let kp = HybridKemCipher::generate_keypair(alg).unwrap();
            let tok = HybridKemCipher::seal(&kp.public_bundle_json().unwrap(), b"hybrid", b"c").unwrap();
            assert_eq!(HybridKemCipher::open(&kp.private_bundle_json().unwrap(), &tok, b"c").unwrap(), b"hybrid");
        }
        for alg in ["ML-DSA-65", "ML-DSA-87"] {
            let kp = MlDsaSigner::generate_keypair(alg).unwrap();
            let sig = MlDsaSigner::sign_token(&kp.private_key_pem, b"msg").unwrap();
            assert!(MlDsaSigner::verify_token(&kp.public_key_pem, b"msg", &sig));
            assert!(!MlDsaSigner::verify_token(&kp.public_key_pem, b"other", &sig));
        }
        let sender = MlDsaSigner::generate_keypair("ML-DSA-65").unwrap();
        let rcpt = HybridKemCipher::generate_keypair("P384-ML-KEM-768").unwrap();
        let env = QuantumSafeCrypto::sign_and_seal(
            &sender.private_key_pem,
            &rcpt.public_bundle_json().unwrap(),
            b"authenticated envelope",
            b"meta",
        )
        .unwrap();
        let opened = QuantumSafeCrypto::open_and_verify(
            &sender.public_key_pem,
            &rcpt.private_bundle_json().unwrap(),
            &env,
            b"meta",
        )
        .unwrap();
        assert_eq!(opened, b"authenticated envelope");
    }
}
