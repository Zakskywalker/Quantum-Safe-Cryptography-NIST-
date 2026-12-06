#!/usr/bin/env node
/**
 * Quantum-Safe Cryptography Library for Node.js (SPEC v1)
 *
 * Zero external npm dependencies — uses built-in `node:crypto` (Node.js >= 24.7 / 26+, OpenSSL 3.5+):
 *   - SymmetricCipher   : AES-256-GCM (PQENC:v1), HKDF-SHA-384, HMAC-SHA-384 blind index (PQBIDX:v1)
 *   - MlKemCipher       : NIST FIPS 203 ML-KEM-768 / ML-KEM-1024 envelope encryption (PQKEM:v1)
 *   - HybridKemCipher   : Defense-in-depth P-384 + ML-KEM-768/1024 combiner (PQHYB:v1)
 *   - MlDsaSigner       : NIST FIPS 204 ML-DSA-65 / ML-DSA-87 digital signatures (PQSIG:v1)
 *   - QuantumSafeCrypto : Unified facade including sign-then-seal envelopes (PQENV:v1)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

export const PQENC_PREFIX = 'PQENC:v1:';
export const PQBIDX_PREFIX = 'PQBIDX:v1:';
export const PQKEM_PREFIX = 'PQKEM:v1:';
export const PQHYB_PREFIX = 'PQHYB:v1:';
export const PQSIG_PREFIX = 'PQSIG:v1:';

const NONCE_LEN = 12;
const TAG_LEN = 16;
const KEY_LEN = 32;
const SALT_LEN = 32;
const P384_POINT_LEN = 97;
const P384_SECRET_LEN = 48;
const P384_SPKI_HEADER = Buffer.from('3076301006072a8648ce3d020106052b81040022036200', 'hex');

const MLKEM_SPECS = Object.freeze({
  'ML-KEM-768': { nodeName: 'ml-kem-768', ctLen: 1088 },
  'ML-KEM-1024': { nodeName: 'ml-kem-1024', ctLen: 1568 },
});

const MLDSA_SPECS = Object.freeze({
  'ML-DSA-65': { nodeName: 'ml-dsa-65', sigLen: 3309 },
  'ML-DSA-87': { nodeName: 'ml-dsa-87', sigLen: 4627 },
});

const HYBRID_SPECS = Object.freeze({
  'P384-ML-KEM-768': 'ML-KEM-768',
  'P384-ML-KEM-1024': 'ML-KEM-1024',
});

const NODE_TO_SPEC_ALG = Object.freeze({
  'ml-kem-768': 'ML-KEM-768',
  'ml-kem-1024': 'ML-KEM-1024',
  'ml-dsa-65': 'ML-DSA-65',
  'ml-dsa-87': 'ML-DSA-87',
});

export class QuantumSafeCryptoError extends Error {
  constructor(message) {
    super(message);
    this.name = 'QuantumSafeCryptoError';
  }
}

function toBuffer(data) {
  if (Buffer.isBuffer(data)) return data;
  if (data instanceof Uint8Array) return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  if (typeof data === 'string') return Buffer.from(data, 'utf8');
  throw new TypeError(`Expected Buffer, Uint8Array, or string; got ${typeof data}`);
}

export function b64uEncode(data) {
  return toBuffer(data).toString('base64url');
}

export function b64uDecode(text) {
  if (typeof text !== 'string') throw new QuantumSafeCryptoError('Expected base64url string.');
  const s = text.trim();
  if (!s) return Buffer.alloc(0);
  if (!/^[A-Za-z0-9_-]+=*$/.test(s)) {
    throw new QuantumSafeCryptoError('Invalid base64url characters.');
  }
  return Buffer.from(s.replace(/=+$/, ''), 'base64url');
}

export function zeroize(buf) {
  if (buf && typeof buf.fill === 'function') buf.fill(0);
}

function loadPublicKey(pemOrDer) {
  try {
    if (typeof pemOrDer === 'string' || (Buffer.isBuffer(pemOrDer) && pemOrDer.includes('-----BEGIN '))) {
      return crypto.createPublicKey(pemOrDer);
    }
    return crypto.createPublicKey({ key: toBuffer(pemOrDer), format: 'der', type: 'spki' });
  } catch (err) {
    throw new QuantumSafeCryptoError(`Failed to parse public key: ${err.message}`);
  }
}

function loadPrivateKey(pemOrDer) {
  try {
    if (typeof pemOrDer === 'string' || (Buffer.isBuffer(pemOrDer) && pemOrDer.includes('-----BEGIN '))) {
      return crypto.createPrivateKey(pemOrDer);
    }
    return crypto.createPrivateKey({ key: toBuffer(pemOrDer), format: 'der', type: 'pkcs8' });
  } catch (err) {
    throw new QuantumSafeCryptoError(`Failed to parse private key: ${err.message}`);
  }
}

function p384PublicKeyToPoint97(pubKeyObj) {
  const spki = pubKeyObj.export({ format: 'der', type: 'spki' });
  if (
    spki.length !== P384_SPKI_HEADER.length + P384_POINT_LEN ||
    !spki.subarray(0, P384_SPKI_HEADER.length).equals(P384_SPKI_HEADER) ||
    spki[P384_SPKI_HEADER.length] !== 0x04
  ) {
    throw new QuantumSafeCryptoError('EC public key must be an uncompressed NIST P-384 (secp384r1) key.');
  }
  return Buffer.from(spki.subarray(P384_SPKI_HEADER.length));
}

function p384Point97ToPublicKey(pt97) {
  if (pt97.length !== P384_POINT_LEN || pt97[0] !== 0x04) {
    throw new QuantumSafeCryptoError('Invalid uncompressed P-384 point.');
  }
  return crypto.createPublicKey({
    key: Buffer.concat([P384_SPKI_HEADER, pt97]),
    format: 'der',
    type: 'spki',
  });
}

function padLeft(buf, len) {
  if (buf.length === len) return buf;
  if (buf.length > len) throw new QuantumSafeCryptoError(`Buffer length ${buf.length} exceeds ${len}.`);
  const out = Buffer.alloc(len);
  buf.copy(out, len - buf.length);
  return out;
}

export class SymmetricCipher {
  static generateKey() {
    return crypto.randomBytes(KEY_LEN);
  }

  static generateKeyHex() {
    return crypto.randomBytes(KEY_LEN).toString('hex');
  }

  static deriveKey(ikm, salt = Buffer.alloc(0), info = Buffer.alloc(0), length = KEY_LEN) {
    if (!Number.isInteger(length) || length <= 0 || length > 255 * 48) {
      throw new QuantumSafeCryptoError(`Invalid HKDF-SHA-384 output length: ${length}`);
    }
    return Buffer.from(crypto.hkdfSync('sha384', toBuffer(ikm), toBuffer(salt), toBuffer(info), length));
  }

  static normalizeKey(rawKey) {
    if ((Buffer.isBuffer(rawKey) || rawKey instanceof Uint8Array) && rawKey.length === KEY_LEN) {
      return Buffer.from(rawKey);
    }
    const trimmed = toBuffer(rawKey).toString('utf8').trim();
    if (!trimmed) throw new QuantumSafeCryptoError('Symmetric key cannot be empty.');
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) return Buffer.from(trimmed, 'hex');
    if ((trimmed.length === 43 || trimmed.length === 44) && /^[A-Za-z0-9+/=_-]+$/.test(trimmed)) {
      const std = trimmed.replace(/-/g, '+').replace(/_/g, '/');
      const padded = std + '='.repeat((4 - (std.length % 4)) % 4);
      const dec = Buffer.from(padded, 'base64');
      if (dec.length === KEY_LEN && dec.toString('base64') === padded) return dec;
    }
    return this.deriveKey(Buffer.from(trimmed, 'utf8'), Buffer.alloc(0), Buffer.from('PQC-SYM-KEY:v1', 'ascii'), KEY_LEN);
  }

  static sha384(data) {
    return crypto.createHash('sha384').update(toBuffer(data)).digest();
  }

  static sha3_256(data) {
    return crypto.createHash('sha3-256').update(toBuffer(data)).digest();
  }

  static constantTimeEquals(a, b) {
    const ba = toBuffer(a);
    const bb = toBuffer(b);
    if (ba.length !== bb.length) return false;
    return crypto.timingSafeEqual(ba, bb);
  }

  static encryptRaw(key, plaintext, aad = Buffer.alloc(0)) {
    const keyBuf = this.normalizeKey(key);
    try {
      const nonce = crypto.randomBytes(NONCE_LEN);
      const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, nonce, { authTagLength: TAG_LEN });
      const aadBuf = toBuffer(aad);
      if (aadBuf.length > 0) cipher.setAAD(aadBuf);
      const ct = Buffer.concat([cipher.update(toBuffer(plaintext)), cipher.final()]);
      const tag = cipher.getAuthTag();
      return { nonce, tag, ciphertext: ct };
    } finally {
      zeroize(keyBuf);
    }
  }

  static decryptRaw(key, nonce, tag, ciphertext, aad = Buffer.alloc(0)) {
    if (nonce.length !== NONCE_LEN || tag.length !== TAG_LEN) {
      throw new QuantumSafeCryptoError('Invalid AES-256-GCM nonce or authentication tag length.');
    }
    const keyBuf = this.normalizeKey(key);
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, nonce, { authTagLength: TAG_LEN });
      const aadBuf = toBuffer(aad);
      if (aadBuf.length > 0) decipher.setAAD(aadBuf);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch {
      throw new QuantumSafeCryptoError('AES-256-GCM authentication tag verification failed.');
    } finally {
      zeroize(keyBuf);
    }
  }

  static encrypt(key, plaintext, aad = Buffer.alloc(0)) {
    const { nonce, tag, ciphertext } = this.encryptRaw(key, plaintext, aad);
    return PQENC_PREFIX + b64uEncode(Buffer.concat([nonce, tag, ciphertext]));
  }

  static decrypt(key, token, aad = Buffer.alloc(0)) {
    if (typeof token !== 'string' || !token.startsWith(PQENC_PREFIX)) {
      throw new QuantumSafeCryptoError("Token does not start with 'PQENC:v1:'.");
    }
    const raw = b64uDecode(token.slice(PQENC_PREFIX.length));
    if (raw.length < NONCE_LEN + TAG_LEN) {
      throw new QuantumSafeCryptoError('Truncated PQENC:v1 token.');
    }
    const nonce = raw.subarray(0, NONCE_LEN);
    const tag = raw.subarray(NONCE_LEN, NONCE_LEN + TAG_LEN);
    const ct = raw.subarray(NONCE_LEN + TAG_LEN);
    return this.decryptRaw(key, nonce, tag, ct, aad);
  }

  static blindIndex(key, value, context = 'default') {
    const master = this.normalizeKey(key);
    const idxKey = this.deriveKey(master, Buffer.alloc(0), Buffer.from(`PQBIDX:v1:${context}`, 'utf8'), 48);
    try {
      const norm = Buffer.from(String(value).trim().toLowerCase(), 'utf8');
      const digest = crypto.createHmac('sha384', idxKey).update(norm).digest();
      return PQBIDX_PREFIX + digest.subarray(0, 32).toString('hex');
    } finally {
      zeroize(master);
      zeroize(idxKey);
    }
  }
}

export class MlKemCipher {
  static SUPPORTED = Object.keys(MLKEM_SPECS);

  static generateKeyPair(algorithm = 'ML-KEM-768') {
    const spec = MLKEM_SPECS[algorithm];
    if (!spec) throw new QuantumSafeCryptoError(`Unsupported ML-KEM algorithm: ${algorithm}`);
    const { publicKey, privateKey } = crypto.generateKeyPairSync(spec.nodeName);
    return {
      algorithm,
      publicKeyPem: publicKey.export({ format: 'pem', type: 'spki' }),
      privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    };
  }

  static encapsulate(publicKey) {
    const pub = loadPublicKey(publicKey);
    const alg = NODE_TO_SPEC_ALG[pub.asymmetricKeyType];
    if (!alg || !MLKEM_SPECS[alg]) {
      throw new QuantumSafeCryptoError(`Unsupported ML-KEM public key type: ${pub.asymmetricKeyType}`);
    }
    const { ciphertext, sharedKey } = crypto.encapsulate(pub);
    return { algorithm: alg, ciphertext, sharedSecret: sharedKey };
  }

  static decapsulate(privateKey, ciphertext) {
    const priv = loadPrivateKey(privateKey);
    const alg = NODE_TO_SPEC_ALG[priv.asymmetricKeyType];
    const spec = MLKEM_SPECS[alg];
    if (!spec) {
      throw new QuantumSafeCryptoError(`Unsupported ML-KEM private key type: ${priv.asymmetricKeyType}`);
    }
    const ctBuf = toBuffer(ciphertext);
    if (ctBuf.length !== spec.ctLen) {
      throw new QuantumSafeCryptoError(`Invalid ${alg} ciphertext length: got ${ctBuf.length}, expected ${spec.ctLen}.`);
    }
    return crypto.decapsulate(priv, ctBuf);
  }

  static seal(publicKey, plaintext, aad = Buffer.alloc(0)) {
    const { algorithm, ciphertext: kemCt, sharedSecret } = this.encapsulate(publicKey);
    let aesKey = null;
    try {
      const salt = crypto.randomBytes(SALT_LEN);
      const info = Buffer.from(`PQKEM:v1:${algorithm}`, 'ascii');
      aesKey = SymmetricCipher.deriveKey(sharedSecret, salt, info, KEY_LEN);
      const boundAad = Buffer.concat([
        Buffer.from(`PQKEM:v1:${algorithm}:`, 'ascii'),
        salt,
        kemCt,
        SymmetricCipher.sha384(aad),
      ]);
      const { nonce, tag, ciphertext } = SymmetricCipher.encryptRaw(aesKey, plaintext, boundAad);
      return ['PQKEM', 'v1', algorithm, b64uEncode(salt), b64uEncode(kemCt), b64uEncode(nonce), b64uEncode(tag), b64uEncode(ciphertext)].join(':');
    } finally {
      zeroize(sharedSecret);
      zeroize(aesKey);
    }
  }

  static open(privateKey, token, aad = Buffer.alloc(0)) {
    const parts = typeof token === 'string' ? token.split(':') : [];
    if (parts.length !== 8 || parts[0] !== 'PQKEM' || parts[1] !== 'v1') {
      throw new QuantumSafeCryptoError('Invalid PQKEM:v1 token format.');
    }
    const alg = parts[2];
    const spec = MLKEM_SPECS[alg];
    if (!spec) throw new QuantumSafeCryptoError(`Unsupported PQKEM algorithm: ${alg}`);
    const priv = loadPrivateKey(privateKey);
    const keyAlg = NODE_TO_SPEC_ALG[priv.asymmetricKeyType];
    if (keyAlg !== alg) {
      throw new QuantumSafeCryptoError(`Key algorithm mismatch: token=${alg}, key=${keyAlg}.`);
    }
    const salt = b64uDecode(parts[3]);
    const kemCt = b64uDecode(parts[4]);
    const nonce = b64uDecode(parts[5]);
    const tag = b64uDecode(parts[6]);
    const ct = b64uDecode(parts[7]);
    if (salt.length !== SALT_LEN || kemCt.length !== spec.ctLen) {
      throw new QuantumSafeCryptoError('Invalid PQKEM:v1 salt or ciphertext length.');
    }
    const ss = crypto.decapsulate(priv, kemCt);
    let aesKey = null;
    try {
      const info = Buffer.from(`PQKEM:v1:${alg}`, 'ascii');
      aesKey = SymmetricCipher.deriveKey(ss, salt, info, KEY_LEN);
      const boundAad = Buffer.concat([
        Buffer.from(`PQKEM:v1:${alg}:`, 'ascii'),
        salt,
        kemCt,
        SymmetricCipher.sha384(aad),
      ]);
      return SymmetricCipher.decryptRaw(aesKey, nonce, tag, ct, boundAad);
    } finally {
      zeroize(ss);
      zeroize(aesKey);
    }
  }
}

export class HybridKemCipher {
  static SUPPORTED = Object.keys(HYBRID_SPECS);

  static generateKeyPair(algorithm = 'P384-ML-KEM-768') {
    const mlkemAlg = HYBRID_SPECS[algorithm];
    if (!mlkemAlg) throw new QuantumSafeCryptoError(`Unsupported hybrid KEM algorithm: ${algorithm}`);
    const pq = MlKemCipher.generateKeyPair(mlkemAlg);
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const bundle = {
      version: 1,
      algorithm,
      mlkem_algorithm: mlkemAlg,
      ec_curve: 'P-384',
      mlkem_public_pem: pq.publicKeyPem,
      mlkem_private_pem: pq.privateKeyPem,
      ec_public_pem: ec.publicKey.export({ format: 'pem', type: 'spki' }),
      ec_private_pem: ec.privateKey.export({ format: 'pem', type: 'pkcs8' }),
    };
    const publicBundle = {
      version: 1,
      algorithm,
      mlkem_algorithm: mlkemAlg,
      ec_curve: 'P-384',
      mlkem_public_pem: bundle.mlkem_public_pem,
      ec_public_pem: bundle.ec_public_pem,
    };
    return {
      algorithm,
      mlkemAlgorithm: mlkemAlg,
      ecCurve: 'P-384',
      ...bundle,
      publicBundleJson: () => JSON.stringify(publicBundle),
      privateBundleJson: () => JSON.stringify(bundle),
    };
  }

  static _parseBundle(bundleOrJson) {
    const obj = typeof bundleOrJson === 'string' ? JSON.parse(bundleOrJson) : bundleOrJson;
    if (!obj || !HYBRID_SPECS[obj.algorithm]) {
      throw new QuantumSafeCryptoError(`Unsupported hybrid key bundle algorithm: ${obj?.algorithm}`);
    }
    return obj;
  }

  static seal(recipientBundle, plaintext, aad = Buffer.alloc(0)) {
    const b = this._parseBundle(recipientBundle);
    const rcptEcPub = loadPublicKey(b.ec_public_pem);
    const rcptPub97 = p384PublicKeyToPoint97(rcptEcPub);
    const encap = MlKemCipher.encapsulate(b.mlkem_public_pem);
    if (encap.algorithm !== HYBRID_SPECS[b.algorithm]) {
      throw new QuantumSafeCryptoError('Hybrid bundle ML-KEM key does not match declared algorithm.');
    }
    const eph = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const ephPub97 = p384PublicKeyToPoint97(eph.publicKey);
    const ecSs = padLeft(crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: rcptEcPub }), P384_SECRET_LEN);
    let ikm = null;
    let aesKey = null;
    try {
      const salt = crypto.randomBytes(SALT_LEN);
      ikm = Buffer.concat([encap.sharedSecret, ecSs]);
      const info = Buffer.concat([
        Buffer.from(`PQHYB:v1:${b.algorithm}:`, 'ascii'),
        SymmetricCipher.sha384(Buffer.concat([ephPub97, rcptPub97, encap.ciphertext])),
      ]);
      aesKey = SymmetricCipher.deriveKey(ikm, salt, info, KEY_LEN);
      const boundAad = Buffer.concat([
        Buffer.from(`PQHYB:v1:${b.algorithm}:`, 'ascii'),
        salt,
        ephPub97,
        encap.ciphertext,
        SymmetricCipher.sha384(aad),
      ]);
      const { nonce, tag, ciphertext } = SymmetricCipher.encryptRaw(aesKey, plaintext, boundAad);
      return ['PQHYB', 'v1', b.algorithm, b64uEncode(salt), b64uEncode(ephPub97), b64uEncode(encap.ciphertext), b64uEncode(nonce), b64uEncode(tag), b64uEncode(ciphertext)].join(':');
    } finally {
      zeroize(encap.sharedSecret);
      zeroize(ecSs);
      zeroize(ikm);
      zeroize(aesKey);
    }
  }

  static open(recipientBundle, token, aad = Buffer.alloc(0)) {
    const parts = typeof token === 'string' ? token.split(':') : [];
    if (parts.length !== 9 || parts[0] !== 'PQHYB' || parts[1] !== 'v1') {
      throw new QuantumSafeCryptoError('Invalid PQHYB:v1 token format.');
    }
    const alg = parts[2];
    const mlkemAlg = HYBRID_SPECS[alg];
    if (!mlkemAlg) throw new QuantumSafeCryptoError(`Unsupported hybrid algorithm: ${alg}`);
    const b = this._parseBundle(recipientBundle);
    if (b.algorithm !== alg) {
      throw new QuantumSafeCryptoError(`Hybrid key algorithm mismatch: token=${alg}, key=${b.algorithm}.`);
    }
    if (!b.mlkem_private_pem || !b.ec_private_pem) {
      throw new QuantumSafeCryptoError('Hybrid private bundle is missing private keys.');
    }
    const salt = b64uDecode(parts[3]);
    const ephPub97 = b64uDecode(parts[4]);
    const kemCt = b64uDecode(parts[5]);
    const nonce = b64uDecode(parts[6]);
    const tag = b64uDecode(parts[7]);
    const ct = b64uDecode(parts[8]);
    if (salt.length !== SALT_LEN || ephPub97.length !== P384_POINT_LEN || kemCt.length !== MLKEM_SPECS[mlkemAlg].ctLen) {
      throw new QuantumSafeCryptoError('Invalid PQHYB:v1 field lengths.');
    }
    const rcptEcPriv = loadPrivateKey(b.ec_private_pem);
    const rcptEcPub = crypto.createPublicKey(rcptEcPriv);
    const rcptPub97 = p384PublicKeyToPoint97(rcptEcPub);
    const ephEcPub = p384Point97ToPublicKey(ephPub97);

    const pqSs = MlKemCipher.decapsulate(b.mlkem_private_pem, kemCt);
    const ecSs = padLeft(crypto.diffieHellman({ privateKey: rcptEcPriv, publicKey: ephEcPub }), P384_SECRET_LEN);
    let ikm = null;
    let aesKey = null;
    try {
      ikm = Buffer.concat([pqSs, ecSs]);
      const info = Buffer.concat([
        Buffer.from(`PQHYB:v1:${alg}:`, 'ascii'),
        SymmetricCipher.sha384(Buffer.concat([ephPub97, rcptPub97, kemCt])),
      ]);
      aesKey = SymmetricCipher.deriveKey(ikm, salt, info, KEY_LEN);
      const boundAad = Buffer.concat([
        Buffer.from(`PQHYB:v1:${alg}:`, 'ascii'),
        salt,
        ephPub97,
        kemCt,
        SymmetricCipher.sha384(aad),
      ]);
      return SymmetricCipher.decryptRaw(aesKey, nonce, tag, ct, boundAad);
    } finally {
      zeroize(pqSs);
      zeroize(ecSs);
      zeroize(ikm);
      zeroize(aesKey);
    }
  }
}

export class MlDsaSigner {
  static SUPPORTED = Object.keys(MLDSA_SPECS);

  static generateKeyPair(algorithm = 'ML-DSA-65') {
    const spec = MLDSA_SPECS[algorithm];
    if (!spec) throw new QuantumSafeCryptoError(`Unsupported ML-DSA algorithm: ${algorithm}`);
    const { publicKey, privateKey } = crypto.generateKeyPairSync(spec.nodeName);
    return {
      algorithm,
      publicKeyPem: publicKey.export({ format: 'pem', type: 'spki' }),
      privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    };
  }

  static sign(privateKey, message) {
    const priv = loadPrivateKey(privateKey);
    const alg = NODE_TO_SPEC_ALG[priv.asymmetricKeyType];
    if (!alg || !MLDSA_SPECS[alg]) {
      throw new QuantumSafeCryptoError(`Unsupported ML-DSA private key type: ${priv.asymmetricKeyType}`);
    }
    return crypto.sign(null, toBuffer(message), priv);
  }

  static verify(publicKey, message, signature) {
    try {
      const pub = loadPublicKey(publicKey);
      const alg = NODE_TO_SPEC_ALG[pub.asymmetricKeyType];
      const spec = MLDSA_SPECS[alg];
      if (!spec) return false;
      const sigBuf = toBuffer(signature);
      if (sigBuf.length !== spec.sigLen) return false;
      return crypto.verify(null, toBuffer(message), pub, sigBuf);
    } catch {
      return false;
    }
  }

  static signToken(privateKey, message) {
    const priv = loadPrivateKey(privateKey);
    const alg = NODE_TO_SPEC_ALG[priv.asymmetricKeyType];
    if (!alg || !MLDSA_SPECS[alg]) {
      throw new QuantumSafeCryptoError(`Unsupported ML-DSA private key type: ${priv.asymmetricKeyType}`);
    }
    const sig = crypto.sign(null, toBuffer(message), priv);
    return `PQSIG:v1:${alg}:${b64uEncode(sig)}`;
  }

  static verifyToken(publicKey, message, token) {
    try {
      const parts = typeof token === 'string' ? token.split(':') : [];
      if (parts.length !== 4 || parts[0] !== 'PQSIG' || parts[1] !== 'v1') return false;
      const alg = parts[2];
      const pub = loadPublicKey(publicKey);
      if (NODE_TO_SPEC_ALG[pub.asymmetricKeyType] !== alg) return false;
      const sig = b64uDecode(parts[3]);
      if (sig.length !== MLDSA_SPECS[alg].sigLen) return false;
      return crypto.verify(null, toBuffer(message), pub, sig);
    } catch {
      return false;
    }
  }
}

export class QuantumSafeCrypto {
  static symmetric = SymmetricCipher;
  static kem = MlKemCipher;
  static hybrid = HybridKemCipher;
  static signer = MlDsaSigner;

  constructor({
    kemAlgorithm = 'ML-KEM-768',
    hybridAlgorithm = 'P384-ML-KEM-768',
    sigAlgorithm = 'ML-DSA-65',
  } = {}) {
    if (!MLKEM_SPECS[kemAlgorithm]) throw new QuantumSafeCryptoError(`Unsupported ML-KEM algorithm: ${kemAlgorithm}`);
    if (!HYBRID_SPECS[hybridAlgorithm]) throw new QuantumSafeCryptoError(`Unsupported hybrid algorithm: ${hybridAlgorithm}`);
    if (!MLDSA_SPECS[sigAlgorithm]) throw new QuantumSafeCryptoError(`Unsupported ML-DSA algorithm: ${sigAlgorithm}`);
    this.kemAlgorithm = kemAlgorithm;
    this.hybridAlgorithm = hybridAlgorithm;
    this.sigAlgorithm = sigAlgorithm;
  }

  generateSymmetricKey() { return SymmetricCipher.generateKey(); }
  encrypt(key, plaintext, aad = Buffer.alloc(0)) { return SymmetricCipher.encrypt(key, plaintext, aad); }
  decrypt(key, token, aad = Buffer.alloc(0)) { return SymmetricCipher.decrypt(key, token, aad); }
  blindIndex(key, value, context = 'default') { return SymmetricCipher.blindIndex(key, value, context); }
  generateKemKeyPair(algorithm = this.kemAlgorithm) { return MlKemCipher.generateKeyPair(algorithm); }
  seal(publicKey, plaintext, aad = Buffer.alloc(0)) { return MlKemCipher.seal(publicKey, plaintext, aad); }
  open(privateKey, token, aad = Buffer.alloc(0)) { return MlKemCipher.open(privateKey, token, aad); }
  generateHybridKeyPair(algorithm = this.hybridAlgorithm) { return HybridKemCipher.generateKeyPair(algorithm); }
  hybridSeal(bundle, plaintext, aad = Buffer.alloc(0)) { return HybridKemCipher.seal(bundle, plaintext, aad); }
  hybridOpen(bundle, token, aad = Buffer.alloc(0)) { return HybridKemCipher.open(bundle, token, aad); }
  generateSigningKeyPair(algorithm = this.sigAlgorithm) { return MlDsaSigner.generateKeyPair(algorithm); }
  sign(privateKey, message) { return MlDsaSigner.signToken(privateKey, message); }
  verify(publicKey, message, token) { return MlDsaSigner.verifyToken(publicKey, message, token); }

  static _envelopeTranscript(pt, aad) {
    return Buffer.concat([Buffer.from('PQENV:v1:', 'ascii'), SymmetricCipher.sha384(aad), pt]);
  }

  static signAndSeal(senderSignPrivateKey, recipientPublicKeyOrBundle, plaintext, aad = Buffer.alloc(0)) {
    const pt = toBuffer(plaintext);
    const aadBuf = toBuffer(aad);
    const sig = MlDsaSigner.signToken(senderSignPrivateKey, this._envelopeTranscript(pt, aadBuf));
    const payload = Buffer.from(JSON.stringify({ v: 1, pt: b64uEncode(pt), sig }), 'utf8');
    const isHybrid =
      (typeof recipientPublicKeyOrBundle === 'object' && !Buffer.isBuffer(recipientPublicKeyOrBundle) && recipientPublicKeyOrBundle !== null) ||
      (typeof recipientPublicKeyOrBundle === 'string' && recipientPublicKeyOrBundle.trimStart().startsWith('{'));
    return isHybrid
      ? HybridKemCipher.seal(recipientPublicKeyOrBundle, payload, aadBuf)
      : MlKemCipher.seal(recipientPublicKeyOrBundle, payload, aadBuf);
  }

  static openAndVerify(senderSignPublicKey, recipientPrivateKeyOrBundle, token, aad = Buffer.alloc(0)) {
    const aadBuf = toBuffer(aad);
    let raw;
    if (typeof token === 'string' && token.startsWith(PQHYB_PREFIX)) {
      raw = HybridKemCipher.open(recipientPrivateKeyOrBundle, token, aadBuf);
    } else if (typeof token === 'string' && token.startsWith(PQKEM_PREFIX)) {
      raw = MlKemCipher.open(recipientPrivateKeyOrBundle, token, aadBuf);
    } else {
      throw new QuantumSafeCryptoError('Unsupported envelope token prefix.');
    }
    let obj;
    try {
      obj = JSON.parse(raw.toString('utf8'));
    } catch (err) {
      throw new QuantumSafeCryptoError(`Malformed PQENV:v1 inner payload: ${err.message}`);
    }
    if (obj?.v !== 1 || typeof obj.pt !== 'string' || typeof obj.sig !== 'string') {
      throw new QuantumSafeCryptoError('Invalid PQENV:v1 payload schema.');
    }
    const pt = b64uDecode(obj.pt);
    if (!MlDsaSigner.verifyToken(senderSignPublicKey, this._envelopeTranscript(pt, aadBuf), obj.sig)) {
      throw new QuantumSafeCryptoError('ML-DSA signature verification failed inside PQENV:v1 envelope.');
    }
    return pt;
  }

  signAndSeal(s, r, p, a = Buffer.alloc(0)) { return QuantumSafeCrypto.signAndSeal(s, r, p, a); }
  openAndVerify(s, r, t, a = Buffer.alloc(0)) { return QuantumSafeCrypto.openAndVerify(s, r, t, a); }
}

function runRpc() {
  try {
    const req = JSON.parse(fs.readFileSync(0, 'utf8'));
    const aad = b64uDecode(req.aad_b64u ?? '');
    let out;
    switch (req.op) {
      case 'sym_encrypt':
        out = { token: SymmetricCipher.encrypt(req.key, b64uDecode(req.pt_b64u), aad) };
        break;
      case 'sym_decrypt':
        out = { pt_b64u: b64uEncode(SymmetricCipher.decrypt(req.key, req.token, aad)) };
        break;
      case 'blind_index':
        out = { index: SymmetricCipher.blindIndex(req.key, req.value, req.context ?? 'default') };
        break;
      case 'kem_keygen': {
        const kp = MlKemCipher.generateKeyPair(req.algorithm ?? 'ML-KEM-768');
        out = { algorithm: kp.algorithm, public_key_pem: kp.publicKeyPem, private_key_pem: kp.privateKeyPem };
        break;
      }
      case 'kem_encap': {
        const e = MlKemCipher.encapsulate(req.public_key_pem);
        out = { algorithm: e.algorithm, ct_b64u: b64uEncode(e.ciphertext), ss_b64u: b64uEncode(e.sharedSecret) };
        break;
      }
      case 'kem_decap':
        out = { ss_b64u: b64uEncode(MlKemCipher.decapsulate(req.private_key_pem, b64uDecode(req.ct_b64u))) };
        break;
      case 'kem_seal':
        out = { token: MlKemCipher.seal(req.public_key_pem, b64uDecode(req.pt_b64u), aad) };
        break;
      case 'kem_open':
        out = { pt_b64u: b64uEncode(MlKemCipher.open(req.private_key_pem, req.token, aad)) };
        break;
      case 'hyb_keygen': {
        const kp = HybridKemCipher.generateKeyPair(req.algorithm ?? 'P384-ML-KEM-768');
        out = { public_bundle: kp.publicBundleJson(), private_bundle: kp.privateBundleJson() };
        break;
      }
      case 'hyb_seal':
        out = { token: HybridKemCipher.seal(req.public_bundle, b64uDecode(req.pt_b64u), aad) };
        break;
      case 'hyb_open':
        out = { pt_b64u: b64uEncode(HybridKemCipher.open(req.private_bundle, req.token, aad)) };
        break;
      case 'dsa_keygen': {
        const kp = MlDsaSigner.generateKeyPair(req.algorithm ?? 'ML-DSA-65');
        out = { algorithm: kp.algorithm, public_key_pem: kp.publicKeyPem, private_key_pem: kp.privateKeyPem };
        break;
      }
      case 'dsa_sign':
        out = { token: MlDsaSigner.signToken(req.private_key_pem, b64uDecode(req.msg_b64u)) };
        break;
      case 'dsa_verify':
        out = { valid: MlDsaSigner.verifyToken(req.public_key_pem, b64uDecode(req.msg_b64u), req.token) };
        break;
      case 'sign_and_seal':
        out = { token: QuantumSafeCrypto.signAndSeal(req.sender_private_pem, req.recipient_public, b64uDecode(req.pt_b64u), aad) };
        break;
      case 'open_and_verify':
        out = { pt_b64u: b64uEncode(QuantumSafeCrypto.openAndVerify(req.sender_public_pem, req.recipient_private, req.token, aad)) };
        break;
      default:
        throw new QuantumSafeCryptoError(`Unknown op: ${req.op}`);
    }
    process.stdout.write(JSON.stringify({ ok: true, ...out }));
  } catch (err) {
    process.stdout.write(JSON.stringify({ ok: false, error: err?.message ?? String(err) }));
    process.exitCode = 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv.includes('--rpc')) {
    runRpc();
  } else {
    const qsc = new QuantumSafeCrypto();
    const k = qsc.generateSymmetricKey();
    const t = qsc.encrypt(k, 'Quantum-safe hello!', 'ctx');
    if (qsc.decrypt(k, t, 'ctx').toString('utf8') !== 'Quantum-safe hello!') {
      throw new Error('Self-check mismatch');
    }
    console.log('Node.js QuantumSafeCrypto self-check OK');
  }
}
