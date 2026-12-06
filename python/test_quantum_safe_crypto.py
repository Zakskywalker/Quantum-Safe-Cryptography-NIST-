#!/usr/bin/env python3
"""Unit test suite for Python QuantumSafeCrypto (SPEC v1)."""

from __future__ import annotations

import unittest

from quantum_safe_crypto import (
    HybridKemCipher,
    MlDsaSigner,
    MlKemCipher,
    QuantumSafeCrypto,
    QuantumSafeCryptoError,
    SymmetricCipher,
    zeroize,
)


class TestQuantumSafeCrypto(unittest.TestCase):
    def test_symmetric_roundtrip_and_tamper(self) -> None:
        key_hex = SymmetricCipher.generate_key_hex()
        msg = "Top-secret post-quantum payload 🚀".encode("utf-8")
        aad = b"tenant=42;table=notes"
        token = SymmetricCipher.encrypt(key_hex, msg, aad=aad)
        self.assertTrue(token.startswith("PQENC:v1:"))
        self.assertEqual(SymmetricCipher.decrypt(key_hex, token, aad=aad), msg)

        # Wrong AAD fails closed
        with self.assertRaises(QuantumSafeCryptoError):
            SymmetricCipher.decrypt(key_hex, token, aad=b"tenant=99")

        # Tampered decoded byte fails closed (avoids flipping unused trailing base64url bits)
        from quantum_safe_crypto import b64u_decode, b64u_encode
        raw_bytes = bytearray(b64u_decode(token[len("PQENC:v1:"):]))
        raw_bytes[-1] ^= 0x01
        flipped = "PQENC:v1:" + b64u_encode(bytes(raw_bytes))
        with self.assertRaises(QuantumSafeCryptoError):
            SymmetricCipher.decrypt(key_hex, flipped, aad=aad)

        # Empty plaintext supported
        empty_tok = SymmetricCipher.encrypt(key_hex, b"")
        self.assertEqual(SymmetricCipher.decrypt(key_hex, empty_tok), b"")

    def test_key_normalization_and_blind_index(self) -> None:
        raw = SymmetricCipher.generate_key()
        self.assertEqual(SymmetricCipher.normalize_key(raw), raw)
        self.assertEqual(SymmetricCipher.normalize_key(raw.hex()), raw)
        idx1 = SymmetricCipher.blind_index(raw, "  Alice@Example.COM ", context="email")
        idx2 = SymmetricCipher.blind_index(raw, "alice@example.com", context="email")
        idx3 = SymmetricCipher.blind_index(raw, "alice@example.com", context="ip")
        self.assertTrue(idx1.startswith("PQBIDX:v1:"))
        self.assertEqual(len(idx1), len("PQBIDX:v1:") + 64)
        self.assertTrue(SymmetricCipher.constant_time_equals(idx1, idx2))
        self.assertNotEqual(idx1, idx3)

    def test_mlkem_768_and_1024(self) -> None:
        for alg, expected_ct in [("ML-KEM-768", 1088), ("ML-KEM-1024", 1568)]:
            kp = MlKemCipher.generate_keypair(alg)
            encap = MlKemCipher.encapsulate(kp.public_key_pem)
            self.assertEqual(len(encap.ciphertext), expected_ct)
            self.assertEqual(len(encap.shared_secret), 32)
            ss2 = MlKemCipher.decapsulate(kp.private_key_pem, encap.ciphertext)
            self.assertEqual(encap.shared_secret, ss2)

            token = MlKemCipher.seal(kp.public_key_pem, b"ML-KEM secret", aad=b"hdr")
            self.assertTrue(token.startswith(f"PQKEM:v1:{alg}:"))
            self.assertEqual(MlKemCipher.open(kp.private_key_pem, token, aad=b"hdr"), b"ML-KEM secret")
            with self.assertRaises(QuantumSafeCryptoError):
                MlKemCipher.open(kp.private_key_pem, token, aad=b"bad")

    def test_hybrid_p384_mlkem(self) -> None:
        for alg in ["P384-ML-KEM-768", "P384-ML-KEM-1024"]:
            kp = HybridKemCipher.generate_keypair(alg)
            tok = HybridKemCipher.seal(kp.public_bundle_json(), b"hybrid envelope data", aad=b"v1")
            self.assertTrue(tok.startswith(f"PQHYB:v1:{alg}:"))
            pt = HybridKemCipher.open(kp.private_bundle_json(), tok, aad=b"v1")
            self.assertEqual(pt, b"hybrid envelope data")
            with self.assertRaises(QuantumSafeCryptoError):
                HybridKemCipher.open(kp.private_bundle_json(), tok, aad=b"tampered")

    def test_mldsa_65_and_87(self) -> None:
        for alg, expected_sig in [("ML-DSA-65", 3309), ("ML-DSA-87", 4627)]:
            kp = MlDsaSigner.generate_keypair(alg)
            sig = MlDsaSigner.sign(kp.private_key_pem, b"signed document")
            self.assertEqual(len(sig), expected_sig)
            self.assertTrue(MlDsaSigner.verify(kp.public_key_pem, b"signed document", sig))
            self.assertFalse(MlDsaSigner.verify(kp.public_key_pem, b"altered document", sig))

            tok = MlDsaSigner.sign_token(kp.private_key_pem, b"token message")
            self.assertTrue(tok.startswith(f"PQSIG:v1:{alg}:"))
            self.assertTrue(MlDsaSigner.verify_token(kp.public_key_pem, b"token message", tok))
            self.assertFalse(MlDsaSigner.verify_token(kp.public_key_pem, b"wrong", tok))

    def test_facade_sign_and_seal(self) -> None:
        qsc = QuantumSafeCrypto()
        sender = qsc.generate_signing_keypair()
        rcpt_kem = qsc.generate_kem_keypair()
        rcpt_hyb = qsc.generate_hybrid_keypair()

        env1 = qsc.sign_and_seal(sender.private_key_pem, rcpt_kem.public_key_pem, "PQKEM auth msg", aad="a1")
        self.assertEqual(qsc.open_and_verify(sender.public_key_pem, rcpt_kem.private_key_pem, env1, aad="a1"), b"PQKEM auth msg")

        env2 = qsc.sign_and_seal(sender.private_key_pem, rcpt_hyb.public_bundle_json(), "Hybrid auth msg", aad="a2")
        self.assertEqual(qsc.open_and_verify(sender.public_key_pem, rcpt_hyb.private_bundle_json(), env2, aad="a2"), b"Hybrid auth msg")

        # Wrong sender key fails verification
        other = qsc.generate_signing_keypair()
        with self.assertRaises(QuantumSafeCryptoError):
            qsc.open_and_verify(other.public_key_pem, rcpt_hyb.private_bundle_json(), env2, aad="a2")

    def test_zeroize(self) -> None:
        buf = bytearray(b"secret-key-material")
        zeroize(buf)
        self.assertEqual(bytes(buf), b"\x00" * len(buf))


if __name__ == "__main__":
    unittest.main(verbosity=2)
