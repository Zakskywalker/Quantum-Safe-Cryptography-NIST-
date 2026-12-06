#!/usr/bin/env python3
"""
Quantum-Safe Cryptography Library for Python (SPEC v1)

Implements interoperable NIST Post-Quantum Cryptography primitives backed by
`cryptography >= 50.0` (OpenSSL 3.5+ / 4.0+):
  - SymmetricCipher : AES-256-GCM (PQENC:v1), HKDF-SHA-384, HMAC-SHA-384 blind index (PQBIDX:v1)
  - MlKemCipher     : NIST FIPS 203 ML-KEM-768 / ML-KEM-1024 envelope encryption (PQKEM:v1)
  - HybridKemCipher : Defense-in-depth P-384 + ML-KEM-768/1024 combiner (PQHYB:v1)
  - MlDsaSigner     : NIST FIPS 204 ML-DSA-65 / ML-DSA-87 digital signatures (PQSIG:v1)
  - QuantumSafeCrypto: Unified facade including sign-then-seal envelopes (PQENV:v1)

All keys use standard RFC 7468 PEM (SPKI public keys, seed-only PKCS#8 private keys)
and interoperate bit-for-bit with the C#, Rust, Java, Node.js, PHP, PowerShell,
and Bash implementations in `quantum_safe_crypto/`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import sys
from dataclasses import dataclass
from typing import Dict, Optional, Tuple, Union

try:
    from cryptography.exceptions import InvalidSignature, InvalidTag
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "quantum_safe_crypto requires `cryptography>=50.0.0` (with OpenSSL 3.5+ ML-KEM/ML-DSA support)."
    ) from exc

BytesLike = Union[bytes, bytearray, memoryview, str]

PQENC_PREFIX = "PQENC:v1:"
PQBIDX_PREFIX = "PQBIDX:v1:"
PQKEM_PREFIX = "PQKEM:v1:"
PQHYB_PREFIX = "PQHYB:v1:"
PQSIG_PREFIX = "PQSIG:v1:"

NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32
SALT_LEN = 32
P384_POINT_LEN = 97
P384_SECRET_LEN = 48

_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")

_MLKEM_CLASSES = {
    "ML-KEM-768": (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, 1088),
    "ML-KEM-1024": (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, 1568),
}

_MLDSA_CLASSES = {
    "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 3309),
    "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 4627),
}

_HYBRID_ALGORITHMS = {
    "P384-ML-KEM-768": "ML-KEM-768",
    "P384-ML-KEM-1024": "ML-KEM-1024",
}


class QuantumSafeCryptoError(RuntimeError):
    """Raised on any cryptographic, key-format, or verification failure."""


def _to_bytes(data: BytesLike) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    if isinstance(data, str):
        return data.encode("utf-8")
    raise TypeError(f"Expected bytes or str, got {type(data).__name__}")


def b64u_encode(data: bytes) -> str:
    """RFC 4648 URL-safe Base64 without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    """Strict RFC 4648 URL-safe Base64 decoder (accepts padded or unpadded)."""
    s = text.strip()
    if not s:
        return b""
    if not re.fullmatch(r"[A-Za-z0-9_-]+=*", s):
        raise QuantumSafeCryptoError("Invalid base64url characters.")
    pad = (4 - (len(s) % 4)) % 4
    try:
        return base64.urlsafe_b64decode((s + ("=" * pad)).encode("ascii"))
    except Exception as exc:
        raise QuantumSafeCryptoError(f"Invalid base64url payload: {exc}") from exc


def zeroize(buf: bytearray) -> None:
    """Best-effort in-place overwrite of a mutable byte buffer."""
    for i in range(len(buf)):
        buf[i] = 0


def _load_public_key(key_pem_or_der: Union[str, bytes]):
    raw = key_pem_or_der.encode("utf-8") if isinstance(key_pem_or_der, str) else bytes(key_pem_or_der)
    try:
        if b"-----BEGIN " in raw:
            return serialization.load_pem_public_key(raw)
        return serialization.load_der_public_key(raw)
    except Exception as exc:
        raise QuantumSafeCryptoError(f"Failed to parse public key: {exc}") from exc


def _load_private_key(key_pem_or_der: Union[str, bytes]):
    raw = key_pem_or_der.encode("utf-8") if isinstance(key_pem_or_der, str) else bytes(key_pem_or_der)
    try:
        if b"-----BEGIN " in raw:
            return serialization.load_pem_private_key(raw, password=None)
        return serialization.load_der_private_key(raw, password=None)
    except Exception as exc:
        raise QuantumSafeCryptoError(f"Failed to parse private key: {exc}") from exc


def _export_public_pem(pub_key) -> str:
    return pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def _export_private_pem(priv_key) -> str:
    return priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _infer_mlkem_algorithm(key) -> str:
    for alg, (priv_cls, pub_cls, _) in _MLKEM_CLASSES.items():
        if isinstance(key, (priv_cls, pub_cls)):
            return alg
    raise QuantumSafeCryptoError(f"Unsupported ML-KEM key type: {type(key).__name__}")


def _infer_mldsa_algorithm(key) -> str:
    for alg, (priv_cls, pub_cls, _) in _MLDSA_CLASSES.items():
        if isinstance(key, (priv_cls, pub_cls)):
            return alg
    raise QuantumSafeCryptoError(f"Unsupported ML-DSA key type: {type(key).__name__}")


@dataclass(frozen=True)
class KeyPair:
    algorithm: str
    public_key_pem: str
    private_key_pem: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "algorithm": self.algorithm,
            "public_key_pem": self.public_key_pem,
            "private_key_pem": self.private_key_pem,
        }


@dataclass(frozen=True)
class KemEncapsulation:
    algorithm: str
    ciphertext: bytes
    shared_secret: bytes


@dataclass(frozen=True)
class HybridKeyPair:
    algorithm: str
    mlkem_algorithm: str
    ec_curve: str
    mlkem_public_pem: str
    mlkem_private_pem: str
    ec_public_pem: str
    ec_private_pem: str

    def public_bundle_json(self) -> str:
        return json.dumps(
            {
                "version": 1,
                "algorithm": self.algorithm,
                "mlkem_algorithm": self.mlkem_algorithm,
                "ec_curve": self.ec_curve,
                "mlkem_public_pem": self.mlkem_public_pem,
                "ec_public_pem": self.ec_public_pem,
            },
            separators=(",", ":"),
        )

    def private_bundle_json(self) -> str:
        return json.dumps(
            {
                "version": 1,
                "algorithm": self.algorithm,
                "mlkem_algorithm": self.mlkem_algorithm,
                "ec_curve": self.ec_curve,
                "mlkem_public_pem": self.mlkem_public_pem,
                "mlkem_private_pem": self.mlkem_private_pem,
                "ec_public_pem": self.ec_public_pem,
                "ec_private_pem": self.ec_private_pem,
            },
            separators=(",", ":"),
        )

    @classmethod
    def from_bundle_json(cls, bundle_json: str) -> "HybridKeyPair":
        try:
            obj = json.loads(bundle_json)
        except Exception as exc:
            raise QuantumSafeCryptoError(f"Invalid hybrid key bundle JSON: {exc}") from exc
        alg = str(obj.get("algorithm", ""))
        if alg not in _HYBRID_ALGORITHMS:
            raise QuantumSafeCryptoError(f"Unsupported hybrid algorithm: {alg!r}")
        return cls(
            algorithm=alg,
            mlkem_algorithm=_HYBRID_ALGORITHMS[alg],
            ec_curve="P-384",
            mlkem_public_pem=str(obj.get("mlkem_public_pem", "")),
            mlkem_private_pem=str(obj.get("mlkem_private_pem", "")),
            ec_public_pem=str(obj.get("ec_public_pem", "")),
            ec_private_pem=str(obj.get("ec_private_pem", "")),
        )


class SymmetricCipher:
    """Quantum-safe symmetric primitives (AES-256-GCM, HKDF-SHA-384, HMAC-SHA-384)."""

    @staticmethod
    def generate_key() -> bytes:
        return secrets.token_bytes(KEY_LEN)

    @staticmethod
    def generate_key_hex() -> str:
        return secrets.token_bytes(KEY_LEN).hex()

    @staticmethod
    def derive_key(ikm: BytesLike, salt: BytesLike = b"", info: BytesLike = b"", length: int = KEY_LEN) -> bytes:
        if length <= 0 or length > 255 * 48:
            raise QuantumSafeCryptoError(f"Invalid HKDF-SHA-384 output length: {length}")
        salt_b = _to_bytes(salt)
        hkdf = HKDF(
            algorithm=hashes.SHA384(),
            length=length,
            salt=salt_b if salt_b else None,
            info=_to_bytes(info),
        )
        return hkdf.derive(_to_bytes(ikm))

    @classmethod
    def normalize_key(cls, raw_key: BytesLike) -> bytes:
        if isinstance(raw_key, (bytes, bytearray, memoryview)) and len(raw_key) == KEY_LEN:
            return bytes(raw_key)
        raw_str = (
            bytes(raw_key).decode("utf-8", errors="strict")
            if isinstance(raw_key, (bytes, bytearray, memoryview))
            else str(raw_key)
        ).strip()
        if not raw_str:
            raise QuantumSafeCryptoError("Symmetric key cannot be empty.")
        if _HEX_64_RE.fullmatch(raw_str):
            return bytes.fromhex(raw_str)
        if len(raw_str) in (43, 44) and _B64_CHARS_RE.fullmatch(raw_str):
            std = raw_str.replace("-", "+").replace("_", "/")
            std += "=" * ((4 - (len(std) % 4)) % 4)
            try:
                decoded = base64.b64decode(std.encode("ascii"), validate=True)
                if len(decoded) == KEY_LEN:
                    return decoded
            except Exception:
                pass
        return cls.derive_key(raw_str.encode("utf-8"), salt=b"", info=b"PQC-SYM-KEY:v1", length=KEY_LEN)

    @staticmethod
    def sha384(data: BytesLike) -> bytes:
        return hashlib.sha384(_to_bytes(data)).digest()

    @staticmethod
    def sha3_256(data: BytesLike) -> bytes:
        return hashlib.sha3_256(_to_bytes(data)).digest()

    @staticmethod
    def constant_time_equals(a: BytesLike, b: BytesLike) -> bool:
        return hmac.compare_digest(_to_bytes(a), _to_bytes(b))

    @classmethod
    def encrypt_raw(
        cls, key: BytesLike, plaintext: BytesLike, aad: BytesLike = b""
    ) -> Tuple[bytes, bytes, bytes]:
        key_buf = bytearray(cls.normalize_key(key))
        try:
            nonce = secrets.token_bytes(NONCE_LEN)
            aad_b = _to_bytes(aad)
            ct_tag = AESGCM(bytes(key_buf)).encrypt(nonce, _to_bytes(plaintext), aad_b if aad_b else None)
            return nonce, ct_tag[-TAG_LEN:], ct_tag[:-TAG_LEN]
        finally:
            zeroize(key_buf)

    @classmethod
    def decrypt_raw(
        cls, key: BytesLike, nonce: bytes, tag: bytes, ciphertext: bytes, aad: BytesLike = b""
    ) -> bytes:
        if len(nonce) != NONCE_LEN or len(tag) != TAG_LEN:
            raise QuantumSafeCryptoError("Invalid AES-256-GCM nonce or authentication tag length.")
        key_buf = bytearray(cls.normalize_key(key))
        try:
            aad_b = _to_bytes(aad)
            return AESGCM(bytes(key_buf)).decrypt(nonce, ciphertext + tag, aad_b if aad_b else None)
        except InvalidTag as exc:
            raise QuantumSafeCryptoError("AES-256-GCM authentication tag verification failed.") from exc
        finally:
            zeroize(key_buf)

    @classmethod
    def encrypt(cls, key: BytesLike, plaintext: BytesLike, aad: BytesLike = b"") -> str:
        nonce, tag, ct = cls.encrypt_raw(key, plaintext, aad=aad)
        return PQENC_PREFIX + b64u_encode(nonce + tag + ct)

    @classmethod
    def decrypt(cls, key: BytesLike, token: str, aad: BytesLike = b"") -> bytes:
        if not isinstance(token, str) or not token.startswith(PQENC_PREFIX):
            raise QuantumSafeCryptoError("Token does not start with 'PQENC:v1:'.")
        raw = b64u_decode(token[len(PQENC_PREFIX) :])
        if len(raw) < NONCE_LEN + TAG_LEN:
            raise QuantumSafeCryptoError("Truncated PQENC:v1 token.")
        nonce = raw[:NONCE_LEN]
        tag = raw[NONCE_LEN : NONCE_LEN + TAG_LEN]
        ct = raw[NONCE_LEN + TAG_LEN :]
        return cls.decrypt_raw(key, nonce, tag, ct, aad=aad)

    @classmethod
    def blind_index(cls, key: BytesLike, value: str, context: str = "default") -> str:
        master = bytearray(cls.normalize_key(key))
        idx_key = bytearray(
            cls.derive_key(bytes(master), salt=b"", info=b"PQBIDX:v1:" + context.encode("utf-8"), length=48)
        )
        try:
            norm = value.strip().lower().encode("utf-8")
            digest = hmac.new(bytes(idx_key), norm, hashlib.sha384).digest()
            return PQBIDX_PREFIX + digest[:32].hex()
        finally:
            zeroize(master)
            zeroize(idx_key)


class MlKemCipher:
    """NIST FIPS 203 ML-KEM key encapsulation and envelope encryption (PQKEM:v1)."""

    SUPPORTED = tuple(_MLKEM_CLASSES.keys())

    @staticmethod
    def generate_keypair(algorithm: str = "ML-KEM-768") -> KeyPair:
        if algorithm not in _MLKEM_CLASSES:
            raise QuantumSafeCryptoError(f"Unsupported ML-KEM algorithm: {algorithm!r}")
        priv_cls = _MLKEM_CLASSES[algorithm][0]
        priv = priv_cls.generate()
        return KeyPair(
            algorithm=algorithm,
            public_key_pem=_export_public_pem(priv.public_key()),
            private_key_pem=_export_private_pem(priv),
        )

    @staticmethod
    def encapsulate(public_key: Union[str, bytes]) -> KemEncapsulation:
        pub = _load_public_key(public_key)
        alg = _infer_mlkem_algorithm(pub)
        shared_secret, ciphertext = pub.encapsulate()
        return KemEncapsulation(algorithm=alg, ciphertext=ciphertext, shared_secret=shared_secret)

    @staticmethod
    def decapsulate(private_key: Union[str, bytes], ciphertext: bytes) -> bytes:
        priv = _load_private_key(private_key)
        alg = _infer_mlkem_algorithm(priv)
        expected_ct = _MLKEM_CLASSES[alg][2]
        if len(ciphertext) != expected_ct:
            raise QuantumSafeCryptoError(
                f"Invalid {alg} ciphertext length: got {len(ciphertext)}, expected {expected_ct}."
            )
        return priv.decapsulate(ciphertext)

    @classmethod
    def seal(cls, public_key: Union[str, bytes], plaintext: BytesLike, aad: BytesLike = b"") -> str:
        encap = cls.encapsulate(public_key)
        ss_buf = bytearray(encap.shared_secret)
        aes_key_buf = bytearray()
        try:
            salt = secrets.token_bytes(SALT_LEN)
            info = f"PQKEM:v1:{encap.algorithm}".encode("ascii")
            aes_key_buf = bytearray(SymmetricCipher.derive_key(bytes(ss_buf), salt=salt, info=info, length=KEY_LEN))
            bound_aad = (
                f"PQKEM:v1:{encap.algorithm}:".encode("ascii")
                + salt
                + encap.ciphertext
                + SymmetricCipher.sha384(aad)
            )
            nonce, tag, ct = SymmetricCipher.encrypt_raw(bytes(aes_key_buf), plaintext, aad=bound_aad)
            return ":".join(
                [
                    "PQKEM",
                    "v1",
                    encap.algorithm,
                    b64u_encode(salt),
                    b64u_encode(encap.ciphertext),
                    b64u_encode(nonce),
                    b64u_encode(tag),
                    b64u_encode(ct),
                ]
            )
        finally:
            zeroize(ss_buf)
            zeroize(aes_key_buf)

    @classmethod
    def open(cls, private_key: Union[str, bytes], token: str, aad: BytesLike = b"") -> bytes:
        parts = token.split(":") if isinstance(token, str) else []
        if len(parts) != 8 or parts[0] != "PQKEM" or parts[1] != "v1":
            raise QuantumSafeCryptoError("Invalid PQKEM:v1 token format.")
        alg = parts[2]
        if alg not in _MLKEM_CLASSES:
            raise QuantumSafeCryptoError(f"Unsupported PQKEM algorithm: {alg!r}")
        priv = _load_private_key(private_key)
        key_alg = _infer_mlkem_algorithm(priv)
        if key_alg != alg:
            raise QuantumSafeCryptoError(f"Key algorithm mismatch: token={alg}, key={key_alg}.")
        salt = b64u_decode(parts[3])
        kem_ct = b64u_decode(parts[4])
        nonce = b64u_decode(parts[5])
        tag = b64u_decode(parts[6])
        ct = b64u_decode(parts[7])
        if len(salt) != SALT_LEN or len(kem_ct) != _MLKEM_CLASSES[alg][2]:
            raise QuantumSafeCryptoError("Invalid PQKEM:v1 salt or ciphertext length.")

        ss_buf = bytearray(priv.decapsulate(kem_ct))
        aes_key_buf = bytearray()
        try:
            info = f"PQKEM:v1:{alg}".encode("ascii")
            aes_key_buf = bytearray(SymmetricCipher.derive_key(bytes(ss_buf), salt=salt, info=info, length=KEY_LEN))
            bound_aad = f"PQKEM:v1:{alg}:".encode("ascii") + salt + kem_ct + SymmetricCipher.sha384(aad)
            return SymmetricCipher.decrypt_raw(bytes(aes_key_buf), nonce, tag, ct, aad=bound_aad)
        finally:
            zeroize(ss_buf)
            zeroize(aes_key_buf)


class HybridKemCipher:
    """Defense-in-depth Hybrid P-384 + ML-KEM envelope encryption (PQHYB:v1)."""

    SUPPORTED = tuple(_HYBRID_ALGORITHMS.keys())

    @staticmethod
    def generate_keypair(algorithm: str = "P384-ML-KEM-768") -> HybridKeyPair:
        if algorithm not in _HYBRID_ALGORITHMS:
            raise QuantumSafeCryptoError(f"Unsupported hybrid KEM algorithm: {algorithm!r}")
        mlkem_alg = _HYBRID_ALGORITHMS[algorithm]
        pq = MlKemCipher.generate_keypair(mlkem_alg)
        ec_priv = ec.generate_private_key(ec.SECP384R1())
        return HybridKeyPair(
            algorithm=algorithm,
            mlkem_algorithm=mlkem_alg,
            ec_curve="P-384",
            mlkem_public_pem=pq.public_key_pem,
            mlkem_private_pem=pq.private_key_pem,
            ec_public_pem=_export_public_pem(ec_priv.public_key()),
            ec_private_pem=_export_private_pem(ec_priv),
        )

    @classmethod
    def seal(
        cls,
        recipient_bundle: Union[HybridKeyPair, str],
        plaintext: BytesLike,
        aad: BytesLike = b"",
    ) -> str:
        kp = (
            recipient_bundle
            if isinstance(recipient_bundle, HybridKeyPair)
            else HybridKeyPair.from_bundle_json(recipient_bundle)
        )
        rcpt_ec_pub = _load_public_key(kp.ec_public_pem)
        if not isinstance(rcpt_ec_pub, ec.EllipticCurvePublicKey) or not isinstance(rcpt_ec_pub.curve, ec.SECP384R1):
            raise QuantumSafeCryptoError("Recipient EC public key must use NIST P-384 (secp384r1).")
        rcpt_pub_97 = rcpt_ec_pub.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        if len(rcpt_pub_97) != P384_POINT_LEN or rcpt_pub_97[0] != 0x04:
            raise QuantumSafeCryptoError("Unexpected P-384 uncompressed public key length.")

        encap = MlKemCipher.encapsulate(kp.mlkem_public_pem)
        if encap.algorithm != kp.mlkem_algorithm:
            raise QuantumSafeCryptoError("Hybrid bundle ML-KEM key does not match declared algorithm.")

        eph_ec_priv = ec.generate_private_key(ec.SECP384R1())
        eph_pub_97 = eph_ec_priv.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        ec_ss_buf = bytearray(eph_ec_priv.exchange(ec.ECDH(), rcpt_ec_pub))
        pq_ss_buf = bytearray(encap.shared_secret)
        ikm_buf = bytearray()
        aes_key_buf = bytearray()
        try:
            salt = secrets.token_bytes(SALT_LEN)
            ikm_buf = bytearray(bytes(pq_ss_buf) + bytes(ec_ss_buf))
            info = (
                f"PQHYB:v1:{kp.algorithm}:".encode("ascii")
                + SymmetricCipher.sha384(eph_pub_97 + rcpt_pub_97 + encap.ciphertext)
            )
            aes_key_buf = bytearray(SymmetricCipher.derive_key(bytes(ikm_buf), salt=salt, info=info, length=KEY_LEN))
            bound_aad = (
                f"PQHYB:v1:{kp.algorithm}:".encode("ascii")
                + salt
                + eph_pub_97
                + encap.ciphertext
                + SymmetricCipher.sha384(aad)
            )
            nonce, tag, ct = SymmetricCipher.encrypt_raw(bytes(aes_key_buf), plaintext, aad=bound_aad)
            return ":".join(
                [
                    "PQHYB",
                    "v1",
                    kp.algorithm,
                    b64u_encode(salt),
                    b64u_encode(eph_pub_97),
                    b64u_encode(encap.ciphertext),
                    b64u_encode(nonce),
                    b64u_encode(tag),
                    b64u_encode(ct),
                ]
            )
        finally:
            zeroize(ec_ss_buf)
            zeroize(pq_ss_buf)
            zeroize(ikm_buf)
            zeroize(aes_key_buf)

    @classmethod
    def open(
        cls,
        recipient_bundle: Union[HybridKeyPair, str],
        token: str,
        aad: BytesLike = b"",
    ) -> bytes:
        parts = token.split(":") if isinstance(token, str) else []
        if len(parts) != 9 or parts[0] != "PQHYB" or parts[1] != "v1":
            raise QuantumSafeCryptoError("Invalid PQHYB:v1 token format.")
        alg = parts[2]
        if alg not in _HYBRID_ALGORITHMS:
            raise QuantumSafeCryptoError(f"Unsupported hybrid algorithm: {alg!r}")
        kp = (
            recipient_bundle
            if isinstance(recipient_bundle, HybridKeyPair)
            else HybridKeyPair.from_bundle_json(recipient_bundle)
        )
        if kp.algorithm != alg:
            raise QuantumSafeCryptoError(f"Hybrid key algorithm mismatch: token={alg}, key={kp.algorithm}.")
        if not kp.mlkem_private_pem or not kp.ec_private_pem:
            raise QuantumSafeCryptoError("Hybrid private bundle is missing private keys.")

        salt = b64u_decode(parts[3])
        eph_pub_97 = b64u_decode(parts[4])
        kem_ct = b64u_decode(parts[5])
        nonce = b64u_decode(parts[6])
        tag = b64u_decode(parts[7])
        ct = b64u_decode(parts[8])

        mlkem_alg = _HYBRID_ALGORITHMS[alg]
        if len(salt) != SALT_LEN or len(eph_pub_97) != P384_POINT_LEN or eph_pub_97[0] != 0x04:
            raise QuantumSafeCryptoError("Invalid PQHYB:v1 salt or ephemeral P-384 public key.")
        if len(kem_ct) != _MLKEM_CLASSES[mlkem_alg][2]:
            raise QuantumSafeCryptoError("Invalid PQHYB:v1 ML-KEM ciphertext length.")

        rcpt_ec_priv = _load_private_key(kp.ec_private_pem)
        if not isinstance(rcpt_ec_priv, ec.EllipticCurvePrivateKey) or not isinstance(rcpt_ec_priv.curve, ec.SECP384R1):
            raise QuantumSafeCryptoError("Recipient EC private key must use NIST P-384 (secp384r1).")
        rcpt_pub_97 = rcpt_ec_priv.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        try:
            eph_ec_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), eph_pub_97)
        except Exception as exc:
            raise QuantumSafeCryptoError(f"Invalid ephemeral P-384 curve point: {exc}") from exc

        pq_ss_buf = bytearray(MlKemCipher.decapsulate(kp.mlkem_private_pem, kem_ct))
        ec_ss_buf = bytearray(rcpt_ec_priv.exchange(ec.ECDH(), eph_ec_pub))
        ikm_buf = bytearray()
        aes_key_buf = bytearray()
        try:
            ikm_buf = bytearray(bytes(pq_ss_buf) + bytes(ec_ss_buf))
            info = (
                f"PQHYB:v1:{alg}:".encode("ascii")
                + SymmetricCipher.sha384(eph_pub_97 + rcpt_pub_97 + kem_ct)
            )
            aes_key_buf = bytearray(SymmetricCipher.derive_key(bytes(ikm_buf), salt=salt, info=info, length=KEY_LEN))
            bound_aad = f"PQHYB:v1:{alg}:".encode("ascii") + salt + eph_pub_97 + kem_ct + SymmetricCipher.sha384(aad)
            return SymmetricCipher.decrypt_raw(bytes(aes_key_buf), nonce, tag, ct, aad=bound_aad)
        finally:
            zeroize(pq_ss_buf)
            zeroize(ec_ss_buf)
            zeroize(ikm_buf)
            zeroize(aes_key_buf)


class MlDsaSigner:
    """NIST FIPS 204 ML-DSA digital signatures (PQSIG:v1)."""

    SUPPORTED = tuple(_MLDSA_CLASSES.keys())

    @staticmethod
    def generate_keypair(algorithm: str = "ML-DSA-65") -> KeyPair:
        if algorithm not in _MLDSA_CLASSES:
            raise QuantumSafeCryptoError(f"Unsupported ML-DSA algorithm: {algorithm!r}")
        priv_cls = _MLDSA_CLASSES[algorithm][0]
        priv = priv_cls.generate()
        return KeyPair(
            algorithm=algorithm,
            public_key_pem=_export_public_pem(priv.public_key()),
            private_key_pem=_export_private_pem(priv),
        )

    @staticmethod
    def sign(private_key: Union[str, bytes], message: BytesLike) -> bytes:
        priv = _load_private_key(private_key)
        _infer_mldsa_algorithm(priv)
        return priv.sign(_to_bytes(message))

    @staticmethod
    def verify(public_key: Union[str, bytes], message: BytesLike, signature: bytes) -> bool:
        try:
            pub = _load_public_key(public_key)
            alg = _infer_mldsa_algorithm(pub)
            if len(signature) != _MLDSA_CLASSES[alg][2]:
                return False
            pub.verify(signature, _to_bytes(message))
            return True
        except (InvalidSignature, QuantumSafeCryptoError, ValueError):
            return False

    @classmethod
    def sign_token(cls, private_key: Union[str, bytes], message: BytesLike) -> str:
        priv = _load_private_key(private_key)
        alg = _infer_mldsa_algorithm(priv)
        sig = priv.sign(_to_bytes(message))
        return f"PQSIG:v1:{alg}:{b64u_encode(sig)}"

    @classmethod
    def verify_token(cls, public_key: Union[str, bytes], message: BytesLike, token: str) -> bool:
        try:
            parts = token.split(":") if isinstance(token, str) else []
            if len(parts) != 4 or parts[0] != "PQSIG" or parts[1] != "v1":
                return False
            alg = parts[2]
            pub = _load_public_key(public_key)
            if _infer_mldsa_algorithm(pub) != alg:
                return False
            sig = b64u_decode(parts[3])
            if len(sig) != _MLDSA_CLASSES[alg][2]:
                return False
            pub.verify(sig, _to_bytes(message))
            return True
        except (InvalidSignature, QuantumSafeCryptoError, ValueError):
            return False


class QuantumSafeCrypto:
    """Unified high-level facade for symmetric, ML-KEM, Hybrid KEM, and ML-DSA operations."""

    symmetric = SymmetricCipher
    kem = MlKemCipher
    hybrid = HybridKemCipher
    signer = MlDsaSigner

    def __init__(
        self,
        kem_algorithm: str = "ML-KEM-768",
        hybrid_algorithm: str = "P384-ML-KEM-768",
        sig_algorithm: str = "ML-DSA-65",
    ) -> None:
        if kem_algorithm not in _MLKEM_CLASSES:
            raise QuantumSafeCryptoError(f"Unsupported ML-KEM algorithm: {kem_algorithm!r}")
        if hybrid_algorithm not in _HYBRID_ALGORITHMS:
            raise QuantumSafeCryptoError(f"Unsupported hybrid algorithm: {hybrid_algorithm!r}")
        if sig_algorithm not in _MLDSA_CLASSES:
            raise QuantumSafeCryptoError(f"Unsupported ML-DSA algorithm: {sig_algorithm!r}")
        self.kem_algorithm = kem_algorithm
        self.hybrid_algorithm = hybrid_algorithm
        self.sig_algorithm = sig_algorithm

    @staticmethod
    def generate_symmetric_key() -> bytes:
        return SymmetricCipher.generate_key()

    @staticmethod
    def encrypt(key: BytesLike, plaintext: BytesLike, aad: BytesLike = b"") -> str:
        return SymmetricCipher.encrypt(key, plaintext, aad=aad)

    @staticmethod
    def decrypt(key: BytesLike, token: str, aad: BytesLike = b"") -> bytes:
        return SymmetricCipher.decrypt(key, token, aad=aad)

    @staticmethod
    def blind_index(key: BytesLike, value: str, context: str = "default") -> str:
        return SymmetricCipher.blind_index(key, value, context=context)

    def generate_kem_keypair(self, algorithm: Optional[str] = None) -> KeyPair:
        return MlKemCipher.generate_keypair(algorithm or self.kem_algorithm)

    @staticmethod
    def seal(public_key: Union[str, bytes], plaintext: BytesLike, aad: BytesLike = b"") -> str:
        return MlKemCipher.seal(public_key, plaintext, aad=aad)

    @staticmethod
    def open(private_key: Union[str, bytes], token: str, aad: BytesLike = b"") -> bytes:
        return MlKemCipher.open(private_key, token, aad=aad)

    def generate_hybrid_keypair(self, algorithm: Optional[str] = None) -> HybridKeyPair:
        return HybridKemCipher.generate_keypair(algorithm or self.hybrid_algorithm)

    @staticmethod
    def hybrid_seal(recipient_bundle: Union[HybridKeyPair, str], plaintext: BytesLike, aad: BytesLike = b"") -> str:
        return HybridKemCipher.seal(recipient_bundle, plaintext, aad=aad)

    @staticmethod
    def hybrid_open(recipient_bundle: Union[HybridKeyPair, str], token: str, aad: BytesLike = b"") -> bytes:
        return HybridKemCipher.open(recipient_bundle, token, aad=aad)

    def generate_signing_keypair(self, algorithm: Optional[str] = None) -> KeyPair:
        return MlDsaSigner.generate_keypair(algorithm or self.sig_algorithm)

    @staticmethod
    def sign(private_key: Union[str, bytes], message: BytesLike) -> str:
        return MlDsaSigner.sign_token(private_key, message)

    @staticmethod
    def verify(public_key: Union[str, bytes], message: BytesLike, token: str) -> bool:
        return MlDsaSigner.verify_token(public_key, message, token)

    @staticmethod
    def _envelope_transcript(plaintext: bytes, aad: bytes) -> bytes:
        return b"PQENV:v1:" + SymmetricCipher.sha384(aad) + plaintext

    @classmethod
    def sign_and_seal(
        cls,
        sender_sign_private_key: Union[str, bytes],
        recipient_public_key_or_bundle: Union[HybridKeyPair, str, bytes],
        plaintext: BytesLike,
        aad: BytesLike = b"",
    ) -> str:
        pt = _to_bytes(plaintext)
        aad_b = _to_bytes(aad)
        sig_token = MlDsaSigner.sign_token(sender_sign_private_key, cls._envelope_transcript(pt, aad_b))
        payload = json.dumps({"v": 1, "pt": b64u_encode(pt), "sig": sig_token}, separators=(",", ":")).encode("utf-8")
        if isinstance(recipient_public_key_or_bundle, HybridKeyPair) or (
            isinstance(recipient_public_key_or_bundle, str) and recipient_public_key_or_bundle.lstrip().startswith("{")
        ):
            return HybridKemCipher.seal(recipient_public_key_or_bundle, payload, aad=aad_b)
        return MlKemCipher.seal(recipient_public_key_or_bundle, payload, aad=aad_b)

    @classmethod
    def open_and_verify(
        cls,
        sender_sign_public_key: Union[str, bytes],
        recipient_private_key_or_bundle: Union[HybridKeyPair, str, bytes],
        token: str,
        aad: BytesLike = b"",
    ) -> bytes:
        aad_b = _to_bytes(aad)
        if token.startswith(PQHYB_PREFIX):
            raw = HybridKemCipher.open(recipient_private_key_or_bundle, token, aad=aad_b)
        elif token.startswith(PQKEM_PREFIX):
            raw = MlKemCipher.open(recipient_private_key_or_bundle, token, aad=aad_b)
        else:
            raise QuantumSafeCryptoError("Unsupported envelope token prefix.")
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise QuantumSafeCryptoError(f"Malformed PQENV:v1 inner payload: {exc}") from exc
        if obj.get("v") != 1 or not isinstance(obj.get("pt"), str) or not isinstance(obj.get("sig"), str):
            raise QuantumSafeCryptoError("Invalid PQENV:v1 payload schema.")
        pt = b64u_decode(obj["pt"])
        if not MlDsaSigner.verify_token(sender_sign_public_key, cls._envelope_transcript(pt, aad_b), obj["sig"]):
            raise QuantumSafeCryptoError("ML-DSA signature verification failed inside PQENV:v1 envelope.")
        return pt


def _cli_main() -> int:
    """JSON stdin/stdout RPC interface for cross-language tooling and shell wrappers."""
    try:
        req = json.loads(sys.stdin.read())
        op = req["op"]
        if op == "sym_encrypt":
            out = {"token": SymmetricCipher.encrypt(req["key"], b64u_decode(req["pt_b64u"]), b64u_decode(req.get("aad_b64u", "")))}
        elif op == "sym_decrypt":
            pt = SymmetricCipher.decrypt(req["key"], req["token"], b64u_decode(req.get("aad_b64u", "")))
            out = {"pt_b64u": b64u_encode(pt)}
        elif op == "blind_index":
            out = {"index": SymmetricCipher.blind_index(req["key"], req["value"], req.get("context", "default"))}
        elif op == "kem_keygen":
            out = MlKemCipher.generate_keypair(req.get("algorithm", "ML-KEM-768")).to_dict()
        elif op == "kem_encap":
            e = MlKemCipher.encapsulate(req["public_key_pem"])
            out = {"algorithm": e.algorithm, "ct_b64u": b64u_encode(e.ciphertext), "ss_b64u": b64u_encode(e.shared_secret)}
        elif op == "kem_decap":
            ss = MlKemCipher.decapsulate(req["private_key_pem"], b64u_decode(req["ct_b64u"]))
            out = {"ss_b64u": b64u_encode(ss)}
        elif op == "kem_seal":
            out = {"token": MlKemCipher.seal(req["public_key_pem"], b64u_decode(req["pt_b64u"]), b64u_decode(req.get("aad_b64u", "")))}
        elif op == "kem_open":
            pt = MlKemCipher.open(req["private_key_pem"], req["token"], b64u_decode(req.get("aad_b64u", "")))
            out = {"pt_b64u": b64u_encode(pt)}
        elif op == "hyb_keygen":
            kp = HybridKemCipher.generate_keypair(req.get("algorithm", "P384-ML-KEM-768"))
            out = {"public_bundle": kp.public_bundle_json(), "private_bundle": kp.private_bundle_json()}
        elif op == "hyb_seal":
            out = {"token": HybridKemCipher.seal(req["public_bundle"], b64u_decode(req["pt_b64u"]), b64u_decode(req.get("aad_b64u", "")))}
        elif op == "hyb_open":
            pt = HybridKemCipher.open(req["private_bundle"], req["token"], b64u_decode(req.get("aad_b64u", "")))
            out = {"pt_b64u": b64u_encode(pt)}
        elif op == "dsa_keygen":
            out = MlDsaSigner.generate_keypair(req.get("algorithm", "ML-DSA-65")).to_dict()
        elif op == "dsa_sign":
            out = {"token": MlDsaSigner.sign_token(req["private_key_pem"], b64u_decode(req["msg_b64u"]))}
        elif op == "dsa_verify":
            out = {"valid": MlDsaSigner.verify_token(req["public_key_pem"], b64u_decode(req["msg_b64u"]), req["token"])}
        elif op == "sign_and_seal":
            out = {
                "token": QuantumSafeCrypto.sign_and_seal(
                    req["sender_private_pem"],
                    req["recipient_public"],
                    b64u_decode(req["pt_b64u"]),
                    b64u_decode(req.get("aad_b64u", "")),
                )
            }
        elif op == "open_and_verify":
            pt = QuantumSafeCrypto.open_and_verify(
                req["sender_public_pem"],
                req["recipient_private"],
                req["token"],
                b64u_decode(req.get("aad_b64u", "")),
            )
            out = {"pt_b64u": b64u_encode(pt)}
        else:
            raise QuantumSafeCryptoError(f"Unknown op: {op!r}")
        sys.stdout.write(json.dumps({"ok": True, **out}))
        return 0
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--rpc":
        raise SystemExit(_cli_main())
    qsc = QuantumSafeCrypto()
    k = qsc.generate_symmetric_key()
    tok = qsc.encrypt(k, "Quantum-safe hello!", aad="ctx")
    assert qsc.decrypt(k, tok, aad="ctx") == b"Quantum-safe hello!"
    print("Python QuantumSafeCrypto self-check OK")
