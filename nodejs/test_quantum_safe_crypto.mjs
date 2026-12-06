#!/usr/bin/env node
import assert from 'node:assert/strict';
import {
  HybridKemCipher,
  MlDsaSigner,
  MlKemCipher,
  QuantumSafeCrypto,
  QuantumSafeCryptoError,
  SymmetricCipher,
  zeroize,
} from './quantum_safe_crypto.mjs';

function run(name, fn) {
  fn();
  console.log(`[PASS] ${name}`);
}

run('symmetric AES-256-GCM round-trip and tamper detection', () => {
  const keyHex = SymmetricCipher.generateKeyHex();
  const msg = Buffer.from('Top-secret post-quantum payload 🚀', 'utf8');
  const aad = Buffer.from('tenant=42;table=notes', 'utf8');
  const token = SymmetricCipher.encrypt(keyHex, msg, aad);
  assert.ok(token.startsWith('PQENC:v1:'));
  assert.deepEqual(SymmetricCipher.decrypt(keyHex, token, aad), msg);
  assert.throws(() => SymmetricCipher.decrypt(keyHex, token, 'wrong-aad'), QuantumSafeCryptoError);
  const rawBytes = Buffer.from(token.slice('PQENC:v1:'.length), 'base64url');
  rawBytes[rawBytes.length - 1] ^= 0x01;
  const bad = 'PQENC:v1:' + rawBytes.toString('base64url');
  assert.throws(() => SymmetricCipher.decrypt(keyHex, bad, aad), QuantumSafeCryptoError);
  const emptyTok = SymmetricCipher.encrypt(keyHex, '');
  assert.equal(SymmetricCipher.decrypt(keyHex, emptyTok).length, 0);
});

run('key normalization and blind index domain separation', () => {
  const raw = SymmetricCipher.generateKey();
  assert.deepEqual(SymmetricCipher.normalizeKey(raw), raw);
  assert.deepEqual(SymmetricCipher.normalizeKey(raw.toString('hex')), raw);
  const i1 = SymmetricCipher.blindIndex(raw, '  Alice@Example.COM ', 'email');
  const i2 = SymmetricCipher.blindIndex(raw, 'alice@example.com', 'email');
  const i3 = SymmetricCipher.blindIndex(raw, 'alice@example.com', 'ip');
  assert.ok(i1.startsWith('PQBIDX:v1:'));
  assert.equal(i1.length, 'PQBIDX:v1:'.length + 64);
  assert.equal(SymmetricCipher.constantTimeEquals(i1, i2), true);
  assert.notEqual(i1, i3);
});

run('ML-KEM-768 and ML-KEM-1024 encapsulate/seal/open', () => {
  for (const [alg, ctLen] of [['ML-KEM-768', 1088], ['ML-KEM-1024', 1568]]) {
    const kp = MlKemCipher.generateKeyPair(alg);
    const enc = MlKemCipher.encapsulate(kp.publicKeyPem);
    assert.equal(enc.ciphertext.length, ctLen);
    assert.equal(enc.sharedSecret.length, 32);
    assert.deepEqual(MlKemCipher.decapsulate(kp.privateKeyPem, enc.ciphertext), enc.sharedSecret);

    const tok = MlKemCipher.seal(kp.publicKeyPem, 'ML-KEM secret', 'hdr');
    assert.ok(tok.startsWith(`PQKEM:v1:${alg}:`));
    assert.equal(MlKemCipher.open(kp.privateKeyPem, tok, 'hdr').toString('utf8'), 'ML-KEM secret');
    assert.throws(() => MlKemCipher.open(kp.privateKeyPem, tok, 'bad'), QuantumSafeCryptoError);
  }
});

run('Hybrid P384-ML-KEM-768 and P384-ML-KEM-1024 seal/open', () => {
  for (const alg of ['P384-ML-KEM-768', 'P384-ML-KEM-1024']) {
    const kp = HybridKemCipher.generateKeyPair(alg);
    const tok = HybridKemCipher.seal(kp.publicBundleJson(), 'hybrid data', 'ctx');
    assert.ok(tok.startsWith(`PQHYB:v1:${alg}:`));
    assert.equal(HybridKemCipher.open(kp.privateBundleJson(), tok, 'ctx').toString('utf8'), 'hybrid data');
    assert.throws(() => HybridKemCipher.open(kp.privateBundleJson(), tok, 'bad'), QuantumSafeCryptoError);
  }
});

run('ML-DSA-65 and ML-DSA-87 sign/verify', () => {
  for (const [alg, sigLen] of [['ML-DSA-65', 3309], ['ML-DSA-87', 4627]]) {
    const kp = MlDsaSigner.generateKeyPair(alg);
    const sig = MlDsaSigner.sign(kp.privateKeyPem, 'signed doc');
    assert.equal(sig.length, sigLen);
    assert.equal(MlDsaSigner.verify(kp.publicKeyPem, 'signed doc', sig), true);
    assert.equal(MlDsaSigner.verify(kp.publicKeyPem, 'tampered', sig), false);
    const tok = MlDsaSigner.signToken(kp.privateKeyPem, 'token msg');
    assert.ok(tok.startsWith(`PQSIG:v1:${alg}:`));
    assert.equal(MlDsaSigner.verifyToken(kp.publicKeyPem, 'token msg', tok), true);
    assert.equal(MlDsaSigner.verifyToken(kp.publicKeyPem, 'other', tok), false);
  }
});

run('QuantumSafeCrypto facade signAndSeal / openAndVerify', () => {
  const qsc = new QuantumSafeCrypto();
  const sender = qsc.generateSigningKeyPair();
  const other = qsc.generateSigningKeyPair();
  const rcptKem = qsc.generateKemKeyPair();
  const rcptHyb = qsc.generateHybridKeyPair();

  const e1 = qsc.signAndSeal(sender.privateKeyPem, rcptKem.publicKeyPem, 'PQKEM auth', 'a1');
  assert.equal(qsc.openAndVerify(sender.publicKeyPem, rcptKem.privateKeyPem, e1, 'a1').toString('utf8'), 'PQKEM auth');

  const e2 = qsc.signAndSeal(sender.privateKeyPem, rcptHyb.publicBundleJson(), 'Hybrid auth', 'a2');
  assert.equal(qsc.openAndVerify(sender.publicKeyPem, rcptHyb.privateBundleJson(), e2, 'a2').toString('utf8'), 'Hybrid auth');
  assert.throws(() => qsc.openAndVerify(other.publicKeyPem, rcptHyb.privateBundleJson(), e2, 'a2'), QuantumSafeCryptoError);

  const b = Buffer.from('secret');
  zeroize(b);
  assert.deepEqual(b, Buffer.alloc(6));
});

console.log('ALL_NODEJS_PQC_TESTS_PASSED');
