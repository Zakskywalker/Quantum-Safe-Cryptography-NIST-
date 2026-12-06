<?php
declare(strict_types=1);

require_once __DIR__ . '/QuantumSafeCrypto.php';

use QuantumSafe\Crypto\HybridKemCipher;
use QuantumSafe\Crypto\MlDsaSigner;
use QuantumSafe\Crypto\MlKemCipher;
use QuantumSafe\Crypto\QuantumSafeCrypto;
use QuantumSafe\Crypto\QuantumSafeCryptoException;
use QuantumSafe\Crypto\SymmetricCipher;

function assertTrue(bool $cond, string $msg): void
{
    if (!$cond) {
        fwrite(STDERR, "[FAIL] {$msg}\n");
        exit(1);
    }
}

function assertThrows(callable $fn, string $msg): void
{
    try {
        $fn();
    } catch (QuantumSafeCryptoException) {
        return;
    }
    fwrite(STDERR, "[FAIL] Expected QuantumSafeCryptoException: {$msg}\n");
    exit(1);
}

echo 'PHP PQC backend mode: ' . QuantumSafeCrypto::backendMode() . "\n";

// 1. Symmetric AES-256-GCM + tamper
$keyHex = SymmetricCipher::generateKeyHex();
$msg = "Top-secret post-quantum payload \u{1F680}";
$aad = 'tenant=42;table=notes';
$tok = SymmetricCipher::encrypt($keyHex, $msg, $aad);
assertTrue(str_starts_with($tok, 'PQENC:v1:'), 'PQENC prefix');
assertTrue(SymmetricCipher::decrypt($keyHex, $tok, $aad) === $msg, 'PQENC roundtrip');
assertThrows(fn() => SymmetricCipher::decrypt($keyHex, $tok, 'wrong-aad'), 'wrong AAD');
$rawTok = \QuantumSafe\Crypto\Encoding::b64uDecode(substr($tok, strlen('PQENC:v1:')));
$rawTok[strlen($rawTok) - 1] = chr(ord($rawTok[strlen($rawTok) - 1]) ^ 0x01);
$bad = 'PQENC:v1:' . \QuantumSafe\Crypto\Encoding::b64uEncode($rawTok);
assertThrows(fn() => SymmetricCipher::decrypt($keyHex, $bad, $aad), 'tampered tag/ct');
$empty = SymmetricCipher::encrypt($keyHex, '');
assertTrue(SymmetricCipher::decrypt($keyHex, $empty) === '', 'empty plaintext');
echo "[PASS] symmetric AES-256-GCM\n";

// 2. Blind index
$rawKey = SymmetricCipher::generateKey();
$i1 = SymmetricCipher::blindIndex($rawKey, '  Alice@Example.COM ', 'email');
$i2 = SymmetricCipher::blindIndex($rawKey, 'alice@example.com', 'email');
$i3 = SymmetricCipher::blindIndex($rawKey, 'alice@example.com', 'ip');
assertTrue(str_starts_with($i1, 'PQBIDX:v1:') && strlen($i1) === 74, 'PQBIDX format');
assertTrue(SymmetricCipher::constantTimeEquals($i1, $i2), 'PQBIDX normalized equality');
assertTrue($i1 !== $i3, 'PQBIDX domain separation');
echo "[PASS] blind index\n";

// 3. ML-KEM-768 & ML-KEM-1024
foreach (['ML-KEM-768' => 1088, 'ML-KEM-1024' => 1568] as $alg => $ctLen) {
    $kp = MlKemCipher::generateKeyPair($alg);
    $enc = MlKemCipher::encapsulate($kp->publicKeyPem);
    assertTrue(strlen($enc->ciphertext) === $ctLen && strlen($enc->sharedSecret) === 32, "{$alg} sizes");
    assertTrue(MlKemCipher::decapsulate($kp->privateKeyPem, $enc->ciphertext) === $enc->sharedSecret, "{$alg} ss match");
    $sealed = MlKemCipher::seal($kp->publicKeyPem, 'ML-KEM secret', 'hdr');
    assertTrue(str_starts_with($sealed, "PQKEM:v1:{$alg}:"), "{$alg} token prefix");
    assertTrue(MlKemCipher::open($kp->privateKeyPem, $sealed, 'hdr') === 'ML-KEM secret', "{$alg} open");
    assertThrows(fn() => MlKemCipher::open($kp->privateKeyPem, $sealed, 'bad'), "{$alg} bad aad");
}
echo "[PASS] ML-KEM-768 & ML-KEM-1024\n";

// 4. Hybrid P-384 + ML-KEM
foreach (['P384-ML-KEM-768', 'P384-ML-KEM-1024'] as $alg) {
    $kp = HybridKemCipher::generateKeyPair($alg);
    $sealed = HybridKemCipher::seal($kp->publicBundleJson(), 'hybrid data', 'ctx');
    assertTrue(str_starts_with($sealed, "PQHYB:v1:{$alg}:"), "{$alg} token prefix");
    assertTrue(HybridKemCipher::open($kp->privateBundleJson(), $sealed, 'ctx') === 'hybrid data', "{$alg} open");
    assertThrows(fn() => HybridKemCipher::open($kp->privateBundleJson(), $sealed, 'bad'), "{$alg} bad aad");
}
echo "[PASS] Hybrid P384-ML-KEM-768 & P384-ML-KEM-1024\n";

// 5. ML-DSA-65 & ML-DSA-87
foreach (['ML-DSA-65' => 3309, 'ML-DSA-87' => 4627] as $alg => $sigLen) {
    $kp = MlDsaSigner::generateKeyPair($alg);
    $sig = MlDsaSigner::sign($kp->privateKeyPem, 'signed doc');
    assertTrue(strlen($sig) === $sigLen, "{$alg} sig len");
    assertTrue(MlDsaSigner::verify($kp->publicKeyPem, 'signed doc', $sig), "{$alg} verify");
    assertTrue(!MlDsaSigner::verify($kp->publicKeyPem, 'tampered', $sig), "{$alg} tamper reject");
    $sigTok = MlDsaSigner::signToken($kp->privateKeyPem, 'token msg');
    assertTrue(str_starts_with($sigTok, "PQSIG:v1:{$alg}:"), "{$alg} token prefix");
    assertTrue(MlDsaSigner::verifyToken($kp->publicKeyPem, 'token msg', $sigTok), "{$alg} token verify");
    assertTrue(!MlDsaSigner::verifyToken($kp->publicKeyPem, 'other', $sigTok), "{$alg} token reject");
}
echo "[PASS] ML-DSA-65 & ML-DSA-87\n";

// 6. Facade sign-then-seal
$qsc = new QuantumSafeCrypto();
$sender = $qsc->generateSigningKeyPair();
$other = $qsc->generateSigningKeyPair();
$rcptKem = $qsc->generateKemKeyPair();
$rcptHyb = $qsc->generateHybridKeyPair();

$e1 = QuantumSafeCrypto::signAndSeal($sender->privateKeyPem, $rcptKem->publicKeyPem, 'PQKEM auth', 'a1');
assertTrue(QuantumSafeCrypto::openAndVerify($sender->publicKeyPem, $rcptKem->privateKeyPem, $e1, 'a1') === 'PQKEM auth', 'PQKEM env');

$e2 = QuantumSafeCrypto::signAndSeal($sender->privateKeyPem, $rcptHyb->publicBundleJson(), 'Hybrid auth', 'a2');
assertTrue(QuantumSafeCrypto::openAndVerify($sender->publicKeyPem, $rcptHyb->privateBundleJson(), $e2, 'a2') === 'Hybrid auth', 'Hybrid env');
assertThrows(fn() => QuantumSafeCrypto::openAndVerify($other->publicKeyPem, $rcptHyb->privateBundleJson(), $e2, 'a2'), 'wrong sender');
echo "[PASS] QuantumSafeCrypto facade signAndSeal / openAndVerify\n";

echo "ALL_PHP_PQC_TESTS_PASSED\n";
