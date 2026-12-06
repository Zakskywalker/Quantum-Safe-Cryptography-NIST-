<?php
declare(strict_types=1);

/**
 * Quantum-Safe Cryptography Library for PHP 8.2+ (SPEC v1)
 *
 * Zero external Composer dependencies:
 *   - SymmetricCipher   : Native ext-openssl AES-256-GCM (PQENC:v1), HKDF-SHA-384, HMAC-SHA-384 (PQBIDX:v1)
 *   - MlKemCipher       : NIST FIPS 203 ML-KEM-768 / ML-KEM-1024 (PQKEM:v1)
 *   - HybridKemCipher   : Defense-in-depth P-384 + ML-KEM-768/1024 (PQHYB:v1)
 *   - MlDsaSigner       : NIST FIPS 204 ML-DSA-65 / ML-DSA-87 (PQSIG:v1)
 *   - QuantumSafeCrypto : Unified facade including sign-then-seal envelopes (PQENV:v1)
 *
 * PQC Backend Priority:
 *   1. In-process native PHP FFI -> OpenSSL 3.5+ libcrypto (zero subprocesses)
 *   2. Optional CLI RPC fallback to sibling Node.js (>=24.7) or Python (cryptography>=50)
 *      when ext-ffi is disabled on locked-down shared hosts.
 */

namespace QuantumSafe\Crypto;

use FFI;
use FFI\CData;
use RuntimeException;
use Throwable;

final class QuantumSafeCryptoException extends RuntimeException {}

final class Encoding
{
    public static function b64uEncode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    public static function b64uDecode(string $text): string
    {
        $s = trim($text);
        if ($s === '') {
            return '';
        }
        if (preg_match('/^[A-Za-z0-9_-]+=*$/', $s) !== 1) {
            throw new QuantumSafeCryptoException('Invalid base64url characters.');
        }
        $std = strtr(rtrim($s, '='), '-_', '+/');
        $pad = (4 - (strlen($std) % 4)) % 4;
        $out = base64_decode($std . str_repeat('=', $pad), true);
        if ($out === false) {
            throw new QuantumSafeCryptoException('Invalid base64url payload.');
        }
        return $out;
    }

    public static function derToPem(string $der, string $label): string
    {
        $body = chunk_split(base64_encode($der), 64, "\n");
        return "-----BEGIN {$label}-----\n{$body}-----END {$label}-----\n";
    }

    public static function pemToDer(string $pemOrDer): string
    {
        if (!str_contains($pemOrDer, '-----BEGIN ')) {
            return $pemOrDer;
        }
        if (preg_match('/-----BEGIN [A-Z0-9 ]+-----\s*(.*?)\s*-----END [A-Z0-9 ]+-----/s', $pemOrDer, $m) !== 1) {
            throw new QuantumSafeCryptoException('Malformed PEM block.');
        }
        $b64 = preg_replace('/\s+/', '', $m[1]) ?? '';
        $der = base64_decode($b64, true);
        if ($der === false || $der === '') {
            throw new QuantumSafeCryptoException('Invalid base64 in PEM block.');
        }
        return $der;
    }

    public static function zeroizeString(string &$secret): void
    {
        if (function_exists('sodium_memzero')) {
            try {
                sodium_memzero($secret);
                return;
            } catch (Throwable) {
            }
        }
        $len = strlen($secret);
        if ($len > 0) {
            $secret = str_repeat("\0", $len);
        }
        $secret = '';
    }
}

final readonly class KeyPair
{
    public function __construct(
        public string $algorithm,
        public string $publicKeyPem,
        public string $privateKeyPem,
    ) {}

    /** @return array{algorithm:string,public_key_pem:string,private_key_pem:string} */
    public function toArray(): array
    {
        return [
            'algorithm' => $this->algorithm,
            'public_key_pem' => $this->publicKeyPem,
            'private_key_pem' => $this->privateKeyPem,
        ];
    }
}

final readonly class KemEncapsulation
{
    public function __construct(
        public string $algorithm,
        public string $ciphertext,
        public string $sharedSecret,
    ) {}
}

final readonly class HybridKeyPair
{
    public function __construct(
        public string $algorithm,
        public string $mlkemAlgorithm,
        public string $ecCurve,
        public string $mlkemPublicPem,
        public string $mlkemPrivatePem,
        public string $ecPublicPem,
        public string $ecPrivatePem,
    ) {}

    public function publicBundleJson(): string
    {
        return (string)json_encode([
            'version' => 1,
            'algorithm' => $this->algorithm,
            'mlkem_algorithm' => $this->mlkemAlgorithm,
            'ec_curve' => $this->ecCurve,
            'mlkem_public_pem' => $this->mlkemPublicPem,
            'ec_public_pem' => $this->ecPublicPem,
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    public function privateBundleJson(): string
    {
        return (string)json_encode([
            'version' => 1,
            'algorithm' => $this->algorithm,
            'mlkem_algorithm' => $this->mlkemAlgorithm,
            'ec_curve' => $this->ecCurve,
            'mlkem_public_pem' => $this->mlkemPublicPem,
            'mlkem_private_pem' => $this->mlkemPrivatePem,
            'ec_public_pem' => $this->ecPublicPem,
            'ec_private_pem' => $this->ecPrivatePem,
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    public static function fromBundleJson(string $json): self
    {
        try {
            $obj = json_decode($json, true, 16, JSON_THROW_ON_ERROR);
        } catch (Throwable $e) {
            throw new QuantumSafeCryptoException('Invalid hybrid key bundle JSON: ' . $e->getMessage(), 0, $e);
        }
        $alg = (string)($obj['algorithm'] ?? '');
        $mlkemAlg = HybridKemCipher::SUPPORTED_MAP[$alg] ?? null;
        if ($mlkemAlg === null) {
            throw new QuantumSafeCryptoException("Unsupported hybrid algorithm: '{$alg}'.");
        }
        return new self(
            algorithm: $alg,
            mlkemAlgorithm: $mlkemAlg,
            ecCurve: 'P-384',
            mlkemPublicPem: (string)($obj['mlkem_public_pem'] ?? ''),
            mlkemPrivatePem: (string)($obj['mlkem_private_pem'] ?? ''),
            ecPublicPem: (string)($obj['ec_public_pem'] ?? ''),
            ecPrivatePem: (string)($obj['ec_private_pem'] ?? ''),
        );
    }
}

/**
 * Internal OpenSSL 3.5+ PQC adapter (native FFI primary, optional sibling RPC fallback).
 */
final class PqcBackend
{
    public const PKCS8_SEED_HEADERS = [
        'ML-KEM-768'  => '3054020100300b060960864801650304040204428040',
        'ML-KEM-1024' => '3054020100300b060960864801650304040304428040',
        'ML-DSA-65'   => '3034020100300b060960864801650304031204228020',
        'ML-DSA-87'   => '3034020100300b060960864801650304031304228020',
    ];

    public const OID_MAP = [
        '0609608648016503040402' => 'ML-KEM-768',
        '0609608648016503040403' => 'ML-KEM-1024',
        '0609608648016503040312' => 'ML-DSA-65',
        '0609608648016503040313' => 'ML-DSA-87',
    ];

    public const SEED_LENS = [
        'ML-KEM-768'  => 64,
        'ML-KEM-1024' => 64,
        'ML-DSA-65'   => 32,
        'ML-DSA-87'   => 32,
    ];

    private static ?FFI $ffi = null;
    private static bool $ffiChecked = false;
    private static string $mode = 'uninitialized';

    public static function mode(): string
    {
        self::getFfi();
        return self::$mode;
    }

    public static function detectAlgorithmFromDer(string $der): string
    {
        $headHex = bin2hex(substr($der, 0, 32));
        foreach (self::OID_MAP as $oidHex => $alg) {
            if (str_contains($headHex, $oidHex)) {
                return $alg;
            }
        }
        throw new QuantumSafeCryptoException('Unable to identify NIST PQC algorithm OID from key DER.');
    }

    private static function getFfi(): ?FFI
    {
        if (self::$ffiChecked) {
            return self::$ffi;
        }
        self::$ffiChecked = true;

        $ffiFlag = strtolower((string)ini_get('ffi.enable'));
        $ffiEnabled = extension_loaded('ffi') && (
            $ffiFlag === '1' || $ffiFlag === 'true' || ($ffiFlag === 'preload' && PHP_SAPI === 'cli')
        );
        if (!$ffiEnabled) {
            self::$mode = 'rpc-fallback';
            return null;
        }

        $candidates = [];
        $envLib = getenv('PQC_LIBCRYPTO_PATH');
        if (is_string($envLib) && trim($envLib) !== '') {
            $candidates[] = trim($envLib);
        }
        if (DIRECTORY_SEPARATOR === '\\') {
            $phpDir = dirname(PHP_BINARY);
            $candidates[] = $phpDir . '\\libcrypto-3-x64.dll';
            $candidates[] = $phpDir . '\\libcrypto-3.dll';
            $candidates[] = 'libcrypto-3-x64.dll';
        } elseif (PHP_OS_FAMILY === 'Darwin') {
            $candidates[] = 'libcrypto.3.dylib';
            $candidates[] = '/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib';
            $candidates[] = '/usr/local/opt/openssl@3/lib/libcrypto.3.dylib';
        } else {
            $candidates[] = 'libcrypto.so.3';
            $candidates[] = '/usr/lib/x86_64-linux-gnu/libcrypto.so.3';
            $candidates[] = '/usr/lib/aarch64-linux-gnu/libcrypto.so.3';
            $candidates[] = '/usr/lib64/libcrypto.so.3';
        }

        $cdef = <<<'CDEF'
            typedef struct evp_pkey_st EVP_PKEY;
            typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;
            typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;
            typedef struct evp_md_ctx_st EVP_MD_CTX;
            typedef struct pkcs8_priv_key_info_st PKCS8_PRIV_KEY_INFO;

            EVP_PKEY *EVP_PKEY_Q_keygen(OSSL_LIB_CTX *libctx, const char *propq, const char *type, ...);
            void EVP_PKEY_free(EVP_PKEY *pkey);
            int i2d_PUBKEY(const EVP_PKEY *a, unsigned char **pp);
            EVP_PKEY *d2i_PUBKEY(EVP_PKEY **a, const unsigned char **pp, long length);
            PKCS8_PRIV_KEY_INFO *d2i_PKCS8_PRIV_KEY_INFO(PKCS8_PRIV_KEY_INFO **a, const unsigned char **pp, long length);
            void PKCS8_PRIV_KEY_INFO_free(PKCS8_PRIV_KEY_INFO *a);
            EVP_PKEY *EVP_PKCS82PKEY(const PKCS8_PRIV_KEY_INFO *p8);
            int EVP_PKEY_get_octet_string_param(const EVP_PKEY *pkey, const char *key_name, unsigned char *buf, size_t max_buf_sz, size_t *out_len);

            EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX *libctx, EVP_PKEY *pkey, const char *propq);
            void EVP_PKEY_CTX_free(EVP_PKEY_CTX *ctx);
            int EVP_PKEY_encapsulate_init(EVP_PKEY_CTX *ctx, const void *params);
            int EVP_PKEY_encapsulate(EVP_PKEY_CTX *ctx, unsigned char *wrappedkey, size_t *wrappedkeylen, unsigned char *genkey, size_t *genkeylen);
            int EVP_PKEY_decapsulate_init(EVP_PKEY_CTX *ctx, const void *params);
            int EVP_PKEY_decapsulate(EVP_PKEY_CTX *ctx, unsigned char *unwrapped, size_t *unwrappedlen, const unsigned char *wrapped, size_t wrappedlen);

            EVP_MD_CTX *EVP_MD_CTX_new(void);
            void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
            int EVP_DigestSignInit_ex(EVP_MD_CTX *ctx, void **pctx, const char *mdname, OSSL_LIB_CTX *libctx, const char *props, EVP_PKEY *pkey, const void *params);
            int EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen, const unsigned char *tbs, size_t tbslen);
            int EVP_DigestVerifyInit_ex(EVP_MD_CTX *ctx, void **pctx, const char *mdname, OSSL_LIB_CTX *libctx, const char *props, EVP_PKEY *pkey, const void *params);
            int EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sigret, size_t siglen, const unsigned char *tbs, size_t tbslen);
        CDEF;

        foreach ($candidates as $path) {
            if (str_contains($path, DIRECTORY_SEPARATOR) && !is_file($path)) {
                continue;
            }
            try {
                $ffi = FFI::cdef($cdef, $path);
                $probe = $ffi->EVP_PKEY_Q_keygen(null, null, 'ML-KEM-768');
                if ($probe !== null) {
                    $ffi->EVP_PKEY_free($probe);
                    self::$ffi = $ffi;
                    self::$mode = 'openssl-ffi';
                    return $ffi;
                }
            } catch (Throwable) {
                continue;
            }
        }

        self::$mode = 'rpc-fallback';
        return null;
    }

    private static function toCBytes(FFI $ffi, string $data): CData
    {
        $len = strlen($data);
        $buf = $ffi->new('unsigned char[' . max(1, $len) . ']');
        if ($len > 0) {
            FFI::memcpy($buf, $data, $len);
        }
        return $buf;
    }

    private static function loadPublicPkey(FFI $ffi, string $der): CData
    {
        $buf = self::toCBytes($ffi, $der);
        $ptr = FFI::cast('const unsigned char *', FFI::addr($buf[0]));
        $pkey = $ffi->d2i_PUBKEY(null, FFI::addr($ptr), strlen($der));
        if ($pkey === null) {
            throw new QuantumSafeCryptoException('OpenSSL failed to decode SPKI public key.');
        }
        return $pkey;
    }

    private static function loadPrivatePkey(FFI $ffi, string $der): CData
    {
        $buf = self::toCBytes($ffi, $der);
        try {
            $ptr = FFI::cast('const unsigned char *', FFI::addr($buf[0]));
            $p8 = $ffi->d2i_PKCS8_PRIV_KEY_INFO(null, FFI::addr($ptr), strlen($der));
            if ($p8 === null) {
                throw new QuantumSafeCryptoException('OpenSSL failed to decode PKCS#8 private key.');
            }
            try {
                $pkey = $ffi->EVP_PKCS82PKEY($p8);
                if ($pkey === null) {
                    throw new QuantumSafeCryptoException('OpenSSL failed to convert PKCS#8 to EVP_PKEY.');
                }
                return $pkey;
            } finally {
                $ffi->PKCS8_PRIV_KEY_INFO_free($p8);
            }
        } finally {
            FFI::memset($buf, 0, max(1, strlen($der)));
        }
    }

    public static function keygen(string $algorithm): KeyPair
    {
        $ffi = self::getFfi();
        if ($ffi === null) {
            $op = str_starts_with($algorithm, 'ML-KEM-') ? 'kem_keygen' : 'dsa_keygen';
            $res = self::rpc(['op' => $op, 'algorithm' => $algorithm]);
            return new KeyPair($algorithm, (string)$res['public_key_pem'], (string)$res['private_key_pem']);
        }

        $pkey = $ffi->EVP_PKEY_Q_keygen(null, null, $algorithm);
        if ($pkey === null) {
            throw new QuantumSafeCryptoException("OpenSSL keygen failed for '{$algorithm}'.");
        }
        try {
            $spkiLen = (int)$ffi->i2d_PUBKEY($pkey, null);
            if ($spkiLen <= 0) {
                throw new QuantumSafeCryptoException("Failed to measure SPKI DER for '{$algorithm}'.");
            }
            $spkiBuf = $ffi->new("unsigned char[{$spkiLen}]");
            $spkiPtr = FFI::cast('unsigned char *', FFI::addr($spkiBuf[0]));
            $written = (int)$ffi->i2d_PUBKEY($pkey, FFI::addr($spkiPtr));
            $spkiDer = FFI::string($spkiBuf, $written);

            $expectedSeedLen = self::SEED_LENS[$algorithm];
            $seedBuf = $ffi->new("unsigned char[{$expectedSeedLen}]");
            $seedOutLen = $ffi->new('size_t');
            try {
                $ok = (int)$ffi->EVP_PKEY_get_octet_string_param(
                    $pkey,
                    'seed',
                    $seedBuf,
                    $expectedSeedLen,
                    FFI::addr($seedOutLen)
                );
                if ($ok !== 1 || (int)$seedOutLen->cdata !== $expectedSeedLen) {
                    throw new QuantumSafeCryptoException("OpenSSL did not return {$expectedSeedLen}-byte seed for '{$algorithm}'.");
                }
                $seed = FFI::string($seedBuf, $expectedSeedLen);
                $hdr = hex2bin(self::PKCS8_SEED_HEADERS[$algorithm]);
                $pkcs8Der = $hdr . $seed;
                $privPem = Encoding::derToPem($pkcs8Der, 'PRIVATE KEY');
                Encoding::zeroizeString($seed);
                Encoding::zeroizeString($pkcs8Der);
            } finally {
                FFI::memset($seedBuf, 0, $expectedSeedLen);
            }

            return new KeyPair(
                algorithm: $algorithm,
                publicKeyPem: Encoding::derToPem($spkiDer, 'PUBLIC KEY'),
                privateKeyPem: $privPem,
            );
        } finally {
            $ffi->EVP_PKEY_free($pkey);
        }
    }

    public static function encapsulate(string $publicKeyPemOrDer): KemEncapsulation
    {
        $der = Encoding::pemToDer($publicKeyPemOrDer);
        $alg = self::detectAlgorithmFromDer($der);
        if (!str_starts_with($alg, 'ML-KEM-')) {
            throw new QuantumSafeCryptoException("Key is '{$alg}', expected ML-KEM.");
        }

        $ffi = self::getFfi();
        if ($ffi === null) {
            $res = self::rpc(['op' => 'kem_encap', 'public_key_pem' => Encoding::derToPem($der, 'PUBLIC KEY')]);
            return new KemEncapsulation(
                $alg,
                Encoding::b64uDecode((string)$res['ct_b64u']),
                Encoding::b64uDecode((string)$res['ss_b64u']),
            );
        }

        $pkey = self::loadPublicPkey($ffi, $der);
        $ctx = null;
        try {
            $ctx = $ffi->EVP_PKEY_CTX_new_from_pkey(null, $pkey, null);
            if ($ctx === null || (int)$ffi->EVP_PKEY_encapsulate_init($ctx, null) !== 1) {
                throw new QuantumSafeCryptoException("OpenSSL encapsulate_init failed for '{$alg}'.");
            }
            $ctLen = $ffi->new('size_t');
            $ssLen = $ffi->new('size_t');
            if ((int)$ffi->EVP_PKEY_encapsulate($ctx, null, FFI::addr($ctLen), null, FFI::addr($ssLen)) !== 1) {
                throw new QuantumSafeCryptoException("OpenSSL encapsulate sizing failed for '{$alg}'.");
            }
            $ctBuf = $ffi->new('unsigned char[' . (int)$ctLen->cdata . ']');
            $ssBuf = $ffi->new('unsigned char[' . (int)$ssLen->cdata . ']');
            try {
                if ((int)$ffi->EVP_PKEY_encapsulate($ctx, $ctBuf, FFI::addr($ctLen), $ssBuf, FFI::addr($ssLen)) !== 1) {
                    throw new QuantumSafeCryptoException("OpenSSL encapsulate failed for '{$alg}'.");
                }
                return new KemEncapsulation(
                    $alg,
                    FFI::string($ctBuf, (int)$ctLen->cdata),
                    FFI::string($ssBuf, (int)$ssLen->cdata),
                );
            } finally {
                FFI::memset($ssBuf, 0, (int)$ssLen->cdata);
            }
        } finally {
            if ($ctx !== null) {
                $ffi->EVP_PKEY_CTX_free($ctx);
            }
            $ffi->EVP_PKEY_free($pkey);
        }
    }

    public static function decapsulate(string $privateKeyPemOrDer, string $ciphertext): string
    {
        $der = Encoding::pemToDer($privateKeyPemOrDer);
        $alg = self::detectAlgorithmFromDer($der);
        $expectedCt = MlKemCipher::CT_LENGTHS[$alg] ?? null;
        if ($expectedCt === null) {
            throw new QuantumSafeCryptoException("Key is '{$alg}', expected ML-KEM.");
        }
        if (strlen($ciphertext) !== $expectedCt) {
            throw new QuantumSafeCryptoException("Invalid {$alg} ciphertext length.");
        }

        $ffi = self::getFfi();
        if ($ffi === null) {
            $res = self::rpc([
                'op' => 'kem_decap',
                'private_key_pem' => Encoding::derToPem($der, 'PRIVATE KEY'),
                'ct_b64u' => Encoding::b64uEncode($ciphertext),
            ]);
            Encoding::zeroizeString($der);
            return Encoding::b64uDecode((string)$res['ss_b64u']);
        }

        $pkey = self::loadPrivatePkey($ffi, $der);
        Encoding::zeroizeString($der);
        $ctx = null;
        try {
            $ctx = $ffi->EVP_PKEY_CTX_new_from_pkey(null, $pkey, null);
            if ($ctx === null || (int)$ffi->EVP_PKEY_decapsulate_init($ctx, null) !== 1) {
                throw new QuantumSafeCryptoException("OpenSSL decapsulate_init failed for '{$alg}'.");
            }
            $ctBuf = self::toCBytes($ffi, $ciphertext);
            $ssLen = $ffi->new('size_t');
            if ((int)$ffi->EVP_PKEY_decapsulate($ctx, null, FFI::addr($ssLen), $ctBuf, strlen($ciphertext)) !== 1) {
                throw new QuantumSafeCryptoException("OpenSSL decapsulate sizing failed for '{$alg}'.");
            }
            $ssBuf = $ffi->new('unsigned char[' . (int)$ssLen->cdata . ']');
            try {
                if ((int)$ffi->EVP_PKEY_decapsulate($ctx, $ssBuf, FFI::addr($ssLen), $ctBuf, strlen($ciphertext)) !== 1) {
                    throw new QuantumSafeCryptoException("OpenSSL decapsulate failed for '{$alg}'.");
                }
                return FFI::string($ssBuf, (int)$ssLen->cdata);
            } finally {
                FFI::memset($ssBuf, 0, (int)$ssLen->cdata);
            }
        } finally {
            if ($ctx !== null) {
                $ffi->EVP_PKEY_CTX_free($ctx);
            }
            $ffi->EVP_PKEY_free($pkey);
        }
    }

    /** @return array{0:string,1:string} [algorithm, rawSignature] */
    public static function sign(string $privateKeyPemOrDer, string $message): array
    {
        $der = Encoding::pemToDer($privateKeyPemOrDer);
        $alg = self::detectAlgorithmFromDer($der);
        if (!isset(MlDsaSigner::SIG_LENGTHS[$alg])) {
            throw new QuantumSafeCryptoException("Key is '{$alg}', expected ML-DSA.");
        }

        $ffi = self::getFfi();
        if ($ffi === null) {
            $res = self::rpc([
                'op' => 'dsa_sign',
                'private_key_pem' => Encoding::derToPem($der, 'PRIVATE KEY'),
                'msg_b64u' => Encoding::b64uEncode($message),
            ]);
            Encoding::zeroizeString($der);
            $parts = explode(':', (string)$res['token']);
            return [$alg, Encoding::b64uDecode($parts[3] ?? '')];
        }

        $pkey = self::loadPrivatePkey($ffi, $der);
        Encoding::zeroizeString($der);
        $mdCtx = null;
        try {
            $mdCtx = $ffi->EVP_MD_CTX_new();
            if ($mdCtx === null || (int)$ffi->EVP_DigestSignInit_ex($mdCtx, null, null, null, null, $pkey, null) !== 1) {
                throw new QuantumSafeCryptoException("OpenSSL DigestSignInit_ex failed for '{$alg}'.");
            }
            $msgBuf = self::toCBytes($ffi, $message);
            $sigLen = $ffi->new('size_t');
            if ((int)$ffi->EVP_DigestSign($mdCtx, null, FFI::addr($sigLen), $msgBuf, strlen($message)) !== 1) {
                throw new QuantumSafeCryptoException("OpenSSL DigestSign sizing failed for '{$alg}'.");
            }
            $sigBuf = $ffi->new('unsigned char[' . (int)$sigLen->cdata . ']');
            if ((int)$ffi->EVP_DigestSign($mdCtx, $sigBuf, FFI::addr($sigLen), $msgBuf, strlen($message)) !== 1) {
                throw new QuantumSafeCryptoException("OpenSSL DigestSign failed for '{$alg}'.");
            }
            return [$alg, FFI::string($sigBuf, (int)$sigLen->cdata)];
        } finally {
            if ($mdCtx !== null) {
                $ffi->EVP_MD_CTX_free($mdCtx);
            }
            $ffi->EVP_PKEY_free($pkey);
        }
    }

    public static function verify(string $publicKeyPemOrDer, string $message, string $signature, ?string $expectedAlg = null): bool
    {
        try {
            $der = Encoding::pemToDer($publicKeyPemOrDer);
            $alg = self::detectAlgorithmFromDer($der);
            $sigExpectedLen = MlDsaSigner::SIG_LENGTHS[$alg] ?? null;
            if ($sigExpectedLen === null || ($expectedAlg !== null && $expectedAlg !== $alg)) {
                return false;
            }
            if (strlen($signature) !== $sigExpectedLen) {
                return false;
            }

            $ffi = self::getFfi();
            if ($ffi === null) {
                $tok = "PQSIG:v1:{$alg}:" . Encoding::b64uEncode($signature);
                $res = self::rpc([
                    'op' => 'dsa_verify',
                    'public_key_pem' => Encoding::derToPem($der, 'PUBLIC KEY'),
                    'msg_b64u' => Encoding::b64uEncode($message),
                    'token' => $tok,
                ]);
                return !empty($res['valid']);
            }

            $pkey = self::loadPublicPkey($ffi, $der);
            $mdCtx = null;
            try {
                $mdCtx = $ffi->EVP_MD_CTX_new();
                if ($mdCtx === null || (int)$ffi->EVP_DigestVerifyInit_ex($mdCtx, null, null, null, null, $pkey, null) !== 1) {
                    return false;
                }
                $msgBuf = self::toCBytes($ffi, $message);
                $sigBuf = self::toCBytes($ffi, $signature);
                return (int)$ffi->EVP_DigestVerify($mdCtx, $sigBuf, strlen($signature), $msgBuf, strlen($message)) === 1;
            } finally {
                if ($mdCtx !== null) {
                    $ffi->EVP_MD_CTX_free($mdCtx);
                }
                $ffi->EVP_PKEY_free($pkey);
            }
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * @param array<string,mixed> $payload
     * @return array<string,mixed>
     */
    private static function rpc(array $payload): array
    {
        if (!function_exists('proc_open')) {
            throw new QuantumSafeCryptoException(
                'OpenSSL 3.5+ PQC requires ext-ffi enabled (ffi.enable=true) with libcrypto 3.5+.'
            );
        }
        $root = dirname(__DIR__);
        $nodeScript = $root . DIRECTORY_SEPARATOR . 'nodejs' . DIRECTORY_SEPARATOR . 'quantum_safe_crypto.mjs';
        $pyScript = $root . DIRECTORY_SEPARATOR . 'python' . DIRECTORY_SEPARATOR . 'quantum_safe_crypto.py';

        $commands = [];
        if (is_file($nodeScript)) {
            $commands[] = ['node', $nodeScript, '--rpc'];
        }
        if (is_file($pyScript)) {
            $pyBin = getenv('PQC_PYTHON_BIN');
            if (is_string($pyBin) && trim($pyBin) !== '') {
                $commands[] = [trim($pyBin), $pyScript, '--rpc'];
            }
            $commands[] = ['python3', $pyScript, '--rpc'];
            $commands[] = ['python', $pyScript, '--rpc'];
        }

        $input = json_encode($payload, JSON_THROW_ON_ERROR);
        $lastErr = 'Enable PHP ext-ffi (ffi.enable=true) with OpenSSL 3.5+, or ensure Node.js >=24.7 is on PATH.';
        foreach ($commands as $cmd) {
            $proc = @proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            if (!is_resource($proc)) {
                continue;
            }
            fwrite($pipes[0], $input);
            fclose($pipes[0]);
            $stdout = stream_get_contents($pipes[1]) ?: '';
            $stderr = stream_get_contents($pipes[2]) ?: '';
            fclose($pipes[1]);
            fclose($pipes[2]);
            $code = proc_close($proc);
            $decoded = json_decode($stdout, true);
            if ($code === 0 && is_array($decoded) && !empty($decoded['ok'])) {
                return $decoded;
            }
            if (is_array($decoded) && isset($decoded['error'])) {
                $lastErr = (string)$decoded['error'];
            } elseif (trim($stderr) !== '') {
                $lastErr = trim($stderr);
            }
        }
        throw new QuantumSafeCryptoException("PQC backend unavailable: {$lastErr}");
    }
}

final class SymmetricCipher
{
    public const PQENC_PREFIX = 'PQENC:v1:';
    public const PQBIDX_PREFIX = 'PQBIDX:v1:';
    public const NONCE_LEN = 12;
    public const TAG_LEN = 16;
    public const KEY_LEN = 32;

    public static function generateKey(): string
    {
        return random_bytes(self::KEY_LEN);
    }

    public static function generateKeyHex(): string
    {
        return bin2hex(random_bytes(self::KEY_LEN));
    }

    public static function deriveKey(string $ikm, string $salt = '', string $info = '', int $length = self::KEY_LEN): string
    {
        if ($length <= 0 || $length > 255 * 48) {
            throw new QuantumSafeCryptoException("Invalid HKDF-SHA-384 output length: {$length}.");
        }
        // NOTE: PHP hash_hkdf parameter order is ($algo, $key, $length, $info, $salt).
        return hash_hkdf('sha384', $ikm, $length, $info, $salt);
    }

    public static function normalizeKey(string $rawKey): string
    {
        if (strlen($rawKey) === self::KEY_LEN) {
            return $rawKey;
        }
        $trimmed = trim($rawKey);
        if ($trimmed === '') {
            throw new QuantumSafeCryptoException('Symmetric key cannot be empty.');
        }
        if (preg_match('/^[0-9a-fA-F]{64}$/', $trimmed) === 1) {
            $bin = hex2bin($trimmed);
            if ($bin !== false && strlen($bin) === self::KEY_LEN) {
                return $bin;
            }
        }
        $len = strlen($trimmed);
        if (($len === 43 || $len === 44) && preg_match('/^[A-Za-z0-9+\/=\-_]+$/', $trimmed) === 1) {
            $std = strtr($trimmed, '-_', '+/');
            $pad = (4 - ($len % 4)) % 4;
            $dec = base64_decode($std . str_repeat('=', $pad), true);
            if ($dec !== false && strlen($dec) === self::KEY_LEN) {
                return $dec;
            }
        }
        return self::deriveKey($trimmed, '', 'PQC-SYM-KEY:v1', self::KEY_LEN);
    }

    public static function sha384(string $data): string
    {
        return hash('sha384', $data, true);
    }

    public static function sha3_256(string $data): string
    {
        return hash('sha3-256', $data, true);
    }

    public static function constantTimeEquals(string $a, string $b): bool
    {
        return hash_equals($a, $b);
    }

    /** @return array{nonce:string,tag:string,ciphertext:string} */
    public static function encryptRaw(string $key, string $plaintext, string $aad = ''): array
    {
        $k = self::normalizeKey($key);
        try {
            $nonce = random_bytes(self::NONCE_LEN);
            $tag = '';
            $ct = openssl_encrypt($plaintext, 'aes-256-gcm', $k, OPENSSL_RAW_DATA, $nonce, $tag, $aad, self::TAG_LEN);
            if ($ct === false || strlen($tag) !== self::TAG_LEN) {
                throw new QuantumSafeCryptoException('AES-256-GCM encryption failed.');
            }
            return ['nonce' => $nonce, 'tag' => $tag, 'ciphertext' => $ct];
        } finally {
            Encoding::zeroizeString($k);
        }
    }

    public static function decryptRaw(string $key, string $nonce, string $tag, string $ciphertext, string $aad = ''): string
    {
        if (strlen($nonce) !== self::NONCE_LEN || strlen($tag) !== self::TAG_LEN) {
            throw new QuantumSafeCryptoException('Invalid AES-256-GCM nonce or authentication tag length.');
        }
        $k = self::normalizeKey($key);
        try {
            $pt = openssl_decrypt($ciphertext, 'aes-256-gcm', $k, OPENSSL_RAW_DATA, $nonce, $tag, $aad);
            if ($pt === false) {
                throw new QuantumSafeCryptoException('AES-256-GCM authentication tag verification failed.');
            }
            return $pt;
        } finally {
            Encoding::zeroizeString($k);
        }
    }

    public static function encrypt(string $key, string $plaintext, string $aad = ''): string
    {
        $enc = self::encryptRaw($key, $plaintext, $aad);
        return self::PQENC_PREFIX . Encoding::b64uEncode($enc['nonce'] . $enc['tag'] . $enc['ciphertext']);
    }

    public static function decrypt(string $key, string $token, string $aad = ''): string
    {
        if (!str_starts_with($token, self::PQENC_PREFIX)) {
            throw new QuantumSafeCryptoException("Token does not start with 'PQENC:v1:'.");
        }
        $raw = Encoding::b64uDecode(substr($token, strlen(self::PQENC_PREFIX)));
        if (strlen($raw) < self::NONCE_LEN + self::TAG_LEN) {
            throw new QuantumSafeCryptoException('Truncated PQENC:v1 token.');
        }
        return self::decryptRaw(
            $key,
            substr($raw, 0, self::NONCE_LEN),
            substr($raw, self::NONCE_LEN, self::TAG_LEN),
            substr($raw, self::NONCE_LEN + self::TAG_LEN),
            $aad,
        );
    }

    public static function blindIndex(string $key, string $value, string $context = 'default'): string
    {
        $master = self::normalizeKey($key);
        $idxKey = self::deriveKey($master, '', 'PQBIDX:v1:' . $context, 48);
        try {
            $norm = strtolower(trim($value));
            $digest = hash_hmac('sha384', $norm, $idxKey, true);
            return self::PQBIDX_PREFIX . bin2hex(substr($digest, 0, 32));
        } finally {
            Encoding::zeroizeString($master);
            Encoding::zeroizeString($idxKey);
        }
    }
}

final class MlKemCipher
{
    public const CT_LENGTHS = [
        'ML-KEM-768'  => 1088,
        'ML-KEM-1024' => 1568,
    ];
    private const SALT_LEN = 32;

    public static function generateKeyPair(string $algorithm = 'ML-KEM-768'): KeyPair
    {
        if (!isset(self::CT_LENGTHS[$algorithm])) {
            throw new QuantumSafeCryptoException("Unsupported ML-KEM algorithm: '{$algorithm}'.");
        }
        return PqcBackend::keygen($algorithm);
    }

    public static function encapsulate(string $publicKeyPemOrDer): KemEncapsulation
    {
        return PqcBackend::encapsulate($publicKeyPemOrDer);
    }

    public static function decapsulate(string $privateKeyPemOrDer, string $ciphertext): string
    {
        return PqcBackend::decapsulate($privateKeyPemOrDer, $ciphertext);
    }

    public static function seal(string $publicKeyPemOrDer, string $plaintext, string $aad = ''): string
    {
        $encap = self::encapsulate($publicKeyPemOrDer);
        $ss = $encap->sharedSecret;
        $aesKey = '';
        try {
            $salt = random_bytes(self::SALT_LEN);
            $aesKey = SymmetricCipher::deriveKey($ss, $salt, "PQKEM:v1:{$encap->algorithm}", SymmetricCipher::KEY_LEN);
            $boundAad = "PQKEM:v1:{$encap->algorithm}:" . $salt . $encap->ciphertext . SymmetricCipher::sha384($aad);
            $enc = SymmetricCipher::encryptRaw($aesKey, $plaintext, $boundAad);
            return implode(':', [
                'PQKEM',
                'v1',
                $encap->algorithm,
                Encoding::b64uEncode($salt),
                Encoding::b64uEncode($encap->ciphertext),
                Encoding::b64uEncode($enc['nonce']),
                Encoding::b64uEncode($enc['tag']),
                Encoding::b64uEncode($enc['ciphertext']),
            ]);
        } finally {
            Encoding::zeroizeString($ss);
            Encoding::zeroizeString($aesKey);
        }
    }

    public static function open(string $privateKeyPemOrDer, string $token, string $aad = ''): string
    {
        $parts = explode(':', $token);
        if (count($parts) !== 8 || $parts[0] !== 'PQKEM' || $parts[1] !== 'v1') {
            throw new QuantumSafeCryptoException('Invalid PQKEM:v1 token format.');
        }
        $alg = $parts[2];
        $expectedCt = self::CT_LENGTHS[$alg] ?? null;
        if ($expectedCt === null) {
            throw new QuantumSafeCryptoException("Unsupported PQKEM algorithm: '{$alg}'.");
        }
        $keyAlg = PqcBackend::detectAlgorithmFromDer(Encoding::pemToDer($privateKeyPemOrDer));
        if ($keyAlg !== $alg) {
            throw new QuantumSafeCryptoException("Key algorithm mismatch: token={$alg}, key={$keyAlg}.");
        }
        $salt = Encoding::b64uDecode($parts[3]);
        $kemCt = Encoding::b64uDecode($parts[4]);
        $nonce = Encoding::b64uDecode($parts[5]);
        $tag = Encoding::b64uDecode($parts[6]);
        $ct = Encoding::b64uDecode($parts[7]);
        if (strlen($salt) !== self::SALT_LEN || strlen($kemCt) !== $expectedCt) {
            throw new QuantumSafeCryptoException('Invalid PQKEM:v1 salt or ciphertext length.');
        }
        $ss = self::decapsulate($privateKeyPemOrDer, $kemCt);
        $aesKey = '';
        try {
            $aesKey = SymmetricCipher::deriveKey($ss, $salt, "PQKEM:v1:{$alg}", SymmetricCipher::KEY_LEN);
            $boundAad = "PQKEM:v1:{$alg}:" . $salt . $kemCt . SymmetricCipher::sha384($aad);
            return SymmetricCipher::decryptRaw($aesKey, $nonce, $tag, $ct, $boundAad);
        } finally {
            Encoding::zeroizeString($ss);
            Encoding::zeroizeString($aesKey);
        }
    }
}

final class HybridKemCipher
{
    public const SUPPORTED_MAP = [
        'P384-ML-KEM-768'  => 'ML-KEM-768',
        'P384-ML-KEM-1024' => 'ML-KEM-1024',
    ];
    private const P384_SPKI_HEADER_HEX = '3076301006072a8648ce3d020106052b81040022036200';
    private const P384_POINT_LEN = 97;
    private const P384_SECRET_LEN = 48;
    private const SALT_LEN = 32;

    private static function extractP384Point97(string $spkiPem): string
    {
        $der = Encoding::pemToDer($spkiPem);
        $hdr = (string)hex2bin(self::P384_SPKI_HEADER_HEX);
        if (strlen($der) !== strlen($hdr) + self::P384_POINT_LEN || !str_starts_with($der, $hdr) || $der[strlen($hdr)] !== "\x04") {
            throw new QuantumSafeCryptoException('EC public key must be an uncompressed NIST P-384 (secp384r1) key.');
        }
        return substr($der, strlen($hdr));
    }

    private static function point97ToPem(string $pt97): string
    {
        if (strlen($pt97) !== self::P384_POINT_LEN || $pt97[0] !== "\x04") {
            throw new QuantumSafeCryptoException('Invalid uncompressed P-384 curve point.');
        }
        $hdr = (string)hex2bin(self::P384_SPKI_HEADER_HEX);
        return Encoding::derToPem($hdr . $pt97, 'PUBLIC KEY');
    }

    /** @return array<string,mixed> */
    private static function ecKeyGenArgs(): array
    {
        $args = [
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'secp384r1',
        ];
        if (DIRECTORY_SEPARATOR === '\\') {
            $envConf = getenv('OPENSSL_CONF');
            if (is_string($envConf) && $envConf !== '' && is_file($envConf)) {
                $args['config'] = $envConf;
                return $args;
            }
            $phpDir = dirname(PHP_BINARY);
            foreach ([
                $phpDir . '\\extras\\ssl\\openssl.cnf',
                $phpDir . '\\ssl\\openssl.cnf',
                $phpDir . '\\openssl.cnf',
            ] as $candidate) {
                if (is_file($candidate)) {
                    $args['config'] = $candidate;
                    return $args;
                }
            }
        }
        return $args;
    }

    public static function generateKeyPair(string $algorithm = 'P384-ML-KEM-768'): HybridKeyPair
    {
        $mlkemAlg = self::SUPPORTED_MAP[$algorithm] ?? null;
        if ($mlkemAlg === null) {
            throw new QuantumSafeCryptoException("Unsupported hybrid KEM algorithm: '{$algorithm}'.");
        }
        $pq = MlKemCipher::generateKeyPair($mlkemAlg);
        $ecArgs = self::ecKeyGenArgs();
        $ecKey = openssl_pkey_new($ecArgs);
        if ($ecKey === false) {
            throw new QuantumSafeCryptoException('Failed to generate P-384 EC key pair: ' . (openssl_error_string() ?: 'unknown OpenSSL error'));
        }
        $ecPrivPem = '';
        if (!openssl_pkey_export($ecKey, $ecPrivPem, null, $ecArgs)) {
            throw new QuantumSafeCryptoException('Failed to export P-384 private key: ' . (openssl_error_string() ?: 'unknown OpenSSL error'));
        }
        $details = openssl_pkey_get_details($ecKey);
        if (!is_array($details) || empty($details['key'])) {
            throw new QuantumSafeCryptoException('Failed to export P-384 public key.');
        }
        return new HybridKeyPair(
            algorithm: $algorithm,
            mlkemAlgorithm: $mlkemAlg,
            ecCurve: 'P-384',
            mlkemPublicPem: $pq->publicKeyPem,
            mlkemPrivatePem: $pq->privateKeyPem,
            ecPublicPem: (string)$details['key'],
            ecPrivatePem: $ecPrivPem,
        );
    }

    public static function seal(HybridKeyPair|string $recipientBundle, string $plaintext, string $aad = ''): string
    {
        $kp = is_string($recipientBundle) ? HybridKeyPair::fromBundleJson($recipientBundle) : $recipientBundle;
        $rcptPub97 = self::extractP384Point97($kp->ecPublicPem);
        $rcptEcPub = openssl_pkey_get_public($kp->ecPublicPem);
        if ($rcptEcPub === false) {
            throw new QuantumSafeCryptoException('Invalid recipient P-384 public key.');
        }

        $encap = MlKemCipher::encapsulate($kp->mlkemPublicPem);
        if ($encap->algorithm !== $kp->mlkemAlgorithm) {
            throw new QuantumSafeCryptoException('Hybrid bundle ML-KEM key does not match declared algorithm.');
        }

        $ephEc = openssl_pkey_new(self::ecKeyGenArgs());
        if ($ephEc === false) {
            throw new QuantumSafeCryptoException('Failed to generate ephemeral P-384 key: ' . (openssl_error_string() ?: 'unknown OpenSSL error'));
        }
        $ephDetails = openssl_pkey_get_details($ephEc);
        $ephPub97 = self::extractP384Point97((string)$ephDetails['key']);

        $rawEcSs = openssl_pkey_derive($rcptEcPub, $ephEc, self::P384_SECRET_LEN);
        if ($rawEcSs === false) {
            throw new QuantumSafeCryptoException('P-384 ECDH derivation failed.');
        }
        $ecSs = str_pad($rawEcSs, self::P384_SECRET_LEN, "\0", STR_PAD_LEFT);
        $pqSs = $encap->sharedSecret;
        $ikm = '';
        $aesKey = '';
        try {
            $salt = random_bytes(self::SALT_LEN);
            $ikm = $pqSs . $ecSs;
            $info = "PQHYB:v1:{$kp->algorithm}:" . SymmetricCipher::sha384($ephPub97 . $rcptPub97 . $encap->ciphertext);
            $aesKey = SymmetricCipher::deriveKey($ikm, $salt, $info, SymmetricCipher::KEY_LEN);
            $boundAad = "PQHYB:v1:{$kp->algorithm}:" . $salt . $ephPub97 . $encap->ciphertext . SymmetricCipher::sha384($aad);
            $enc = SymmetricCipher::encryptRaw($aesKey, $plaintext, $boundAad);
            return implode(':', [
                'PQHYB',
                'v1',
                $kp->algorithm,
                Encoding::b64uEncode($salt),
                Encoding::b64uEncode($ephPub97),
                Encoding::b64uEncode($encap->ciphertext),
                Encoding::b64uEncode($enc['nonce']),
                Encoding::b64uEncode($enc['tag']),
                Encoding::b64uEncode($enc['ciphertext']),
            ]);
        } finally {
            Encoding::zeroizeString($rawEcSs);
            Encoding::zeroizeString($ecSs);
            Encoding::zeroizeString($pqSs);
            Encoding::zeroizeString($ikm);
            Encoding::zeroizeString($aesKey);
        }
    }

    public static function open(HybridKeyPair|string $recipientBundle, string $token, string $aad = ''): string
    {
        $parts = explode(':', $token);
        if (count($parts) !== 9 || $parts[0] !== 'PQHYB' || $parts[1] !== 'v1') {
            throw new QuantumSafeCryptoException('Invalid PQHYB:v1 token format.');
        }
        $alg = $parts[2];
        $mlkemAlg = self::SUPPORTED_MAP[$alg] ?? null;
        if ($mlkemAlg === null) {
            throw new QuantumSafeCryptoException("Unsupported hybrid algorithm: '{$alg}'.");
        }
        $kp = is_string($recipientBundle) ? HybridKeyPair::fromBundleJson($recipientBundle) : $recipientBundle;
        if ($kp->algorithm !== $alg) {
            throw new QuantumSafeCryptoException("Hybrid key algorithm mismatch: token={$alg}, key={$kp->algorithm}.");
        }
        if ($kp->mlkemPrivatePem === '' || $kp->ecPrivatePem === '') {
            throw new QuantumSafeCryptoException('Hybrid private bundle is missing private keys.');
        }

        $salt = Encoding::b64uDecode($parts[3]);
        $ephPub97 = Encoding::b64uDecode($parts[4]);
        $kemCt = Encoding::b64uDecode($parts[5]);
        $nonce = Encoding::b64uDecode($parts[6]);
        $tag = Encoding::b64uDecode($parts[7]);
        $ct = Encoding::b64uDecode($parts[8]);
        if (
            strlen($salt) !== self::SALT_LEN
            || strlen($ephPub97) !== self::P384_POINT_LEN
            || strlen($kemCt) !== MlKemCipher::CT_LENGTHS[$mlkemAlg]
        ) {
            throw new QuantumSafeCryptoException('Invalid PQHYB:v1 field lengths.');
        }

        $rcptEcPriv = openssl_pkey_get_private($kp->ecPrivatePem);
        if ($rcptEcPriv === false) {
            throw new QuantumSafeCryptoException('Invalid recipient P-384 private key.');
        }
        $rcptDetails = openssl_pkey_get_details($rcptEcPriv);
        $rcptPub97 = self::extractP384Point97((string)$rcptDetails['key']);

        $ephEcPub = openssl_pkey_get_public(self::point97ToPem($ephPub97));
        if ($ephEcPub === false) {
            throw new QuantumSafeCryptoException('Invalid ephemeral P-384 curve point.');
        }

        $pqSs = MlKemCipher::decapsulate($kp->mlkemPrivatePem, $kemCt);
        $rawEcSs = openssl_pkey_derive($ephEcPub, $rcptEcPriv, self::P384_SECRET_LEN);
        if ($rawEcSs === false) {
            Encoding::zeroizeString($pqSs);
            throw new QuantumSafeCryptoException('P-384 ECDH derivation failed.');
        }
        $ecSs = str_pad($rawEcSs, self::P384_SECRET_LEN, "\0", STR_PAD_LEFT);
        $ikm = '';
        $aesKey = '';
        try {
            $ikm = $pqSs . $ecSs;
            $info = "PQHYB:v1:{$alg}:" . SymmetricCipher::sha384($ephPub97 . $rcptPub97 . $kemCt);
            $aesKey = SymmetricCipher::deriveKey($ikm, $salt, $info, SymmetricCipher::KEY_LEN);
            $boundAad = "PQHYB:v1:{$alg}:" . $salt . $ephPub97 . $kemCt . SymmetricCipher::sha384($aad);
            return SymmetricCipher::decryptRaw($aesKey, $nonce, $tag, $ct, $boundAad);
        } finally {
            Encoding::zeroizeString($rawEcSs);
            Encoding::zeroizeString($ecSs);
            Encoding::zeroizeString($pqSs);
            Encoding::zeroizeString($ikm);
            Encoding::zeroizeString($aesKey);
        }
    }
}

final class MlDsaSigner
{
    public const SIG_LENGTHS = [
        'ML-DSA-65' => 3309,
        'ML-DSA-87' => 4627,
    ];

    public static function generateKeyPair(string $algorithm = 'ML-DSA-65'): KeyPair
    {
        if (!isset(self::SIG_LENGTHS[$algorithm])) {
            throw new QuantumSafeCryptoException("Unsupported ML-DSA algorithm: '{$algorithm}'.");
        }
        return PqcBackend::keygen($algorithm);
    }

    public static function sign(string $privateKeyPemOrDer, string $message): string
    {
        return PqcBackend::sign($privateKeyPemOrDer, $message)[1];
    }

    public static function verify(string $publicKeyPemOrDer, string $message, string $signature): bool
    {
        return PqcBackend::verify($publicKeyPemOrDer, $message, $signature);
    }

    public static function signToken(string $privateKeyPemOrDer, string $message): string
    {
        [$alg, $sig] = PqcBackend::sign($privateKeyPemOrDer, $message);
        return "PQSIG:v1:{$alg}:" . Encoding::b64uEncode($sig);
    }

    public static function verifyToken(string $publicKeyPemOrDer, string $message, string $token): bool
    {
        $parts = explode(':', $token);
        if (count($parts) !== 4 || $parts[0] !== 'PQSIG' || $parts[1] !== 'v1') {
            return false;
        }
        try {
            $sig = Encoding::b64uDecode($parts[3]);
        } catch (Throwable) {
            return false;
        }
        return PqcBackend::verify($publicKeyPemOrDer, $message, $sig, $parts[2]);
    }
}

final class QuantumSafeCrypto
{
    public function __construct(
        public readonly string $kemAlgorithm = 'ML-KEM-768',
        public readonly string $hybridAlgorithm = 'P384-ML-KEM-768',
        public readonly string $sigAlgorithm = 'ML-DSA-65',
    ) {
        if (!isset(MlKemCipher::CT_LENGTHS[$kemAlgorithm])) {
            throw new QuantumSafeCryptoException("Unsupported ML-KEM algorithm: '{$kemAlgorithm}'.");
        }
        if (!isset(HybridKemCipher::SUPPORTED_MAP[$hybridAlgorithm])) {
            throw new QuantumSafeCryptoException("Unsupported hybrid algorithm: '{$hybridAlgorithm}'.");
        }
        if (!isset(MlDsaSigner::SIG_LENGTHS[$sigAlgorithm])) {
            throw new QuantumSafeCryptoException("Unsupported ML-DSA algorithm: '{$sigAlgorithm}'.");
        }
    }

    public static function backendMode(): string
    {
        return PqcBackend::mode();
    }

    public function generateSymmetricKey(): string { return SymmetricCipher::generateKey(); }
    public function encrypt(string $key, string $plaintext, string $aad = ''): string { return SymmetricCipher::encrypt($key, $plaintext, $aad); }
    public function decrypt(string $key, string $token, string $aad = ''): string { return SymmetricCipher::decrypt($key, $token, $aad); }
    public function blindIndex(string $key, string $value, string $context = 'default'): string { return SymmetricCipher::blindIndex($key, $value, $context); }
    public function generateKemKeyPair(?string $algorithm = null): KeyPair { return MlKemCipher::generateKeyPair($algorithm ?? $this->kemAlgorithm); }
    public function seal(string $publicKey, string $plaintext, string $aad = ''): string { return MlKemCipher::seal($publicKey, $plaintext, $aad); }
    public function open(string $privateKey, string $token, string $aad = ''): string { return MlKemCipher::open($privateKey, $token, $aad); }
    public function generateHybridKeyPair(?string $algorithm = null): HybridKeyPair { return HybridKemCipher::generateKeyPair($algorithm ?? $this->hybridAlgorithm); }
    public function hybridSeal(HybridKeyPair|string $bundle, string $plaintext, string $aad = ''): string { return HybridKemCipher::seal($bundle, $plaintext, $aad); }
    public function hybridOpen(HybridKeyPair|string $bundle, string $token, string $aad = ''): string { return HybridKemCipher::open($bundle, $token, $aad); }
    public function generateSigningKeyPair(?string $algorithm = null): KeyPair { return MlDsaSigner::generateKeyPair($algorithm ?? $this->sigAlgorithm); }
    public function sign(string $privateKey, string $message): string { return MlDsaSigner::signToken($privateKey, $message); }
    public function verify(string $publicKey, string $message, string $token): bool { return MlDsaSigner::verifyToken($publicKey, $message, $token); }

    private static function envelopeTranscript(string $plaintext, string $aad): string
    {
        return 'PQENV:v1:' . SymmetricCipher::sha384($aad) . $plaintext;
    }

    public static function signAndSeal(
        string $senderSignPrivateKey,
        HybridKeyPair|string $recipientPublicKeyOrBundle,
        string $plaintext,
        string $aad = '',
    ): string {
        $sig = MlDsaSigner::signToken($senderSignPrivateKey, self::envelopeTranscript($plaintext, $aad));
        $payload = json_encode([
            'v' => 1,
            'pt' => Encoding::b64uEncode($plaintext),
            'sig' => $sig,
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        if ($recipientPublicKeyOrBundle instanceof HybridKeyPair || str_starts_with(ltrim($recipientPublicKeyOrBundle), '{')) {
            return HybridKemCipher::seal($recipientPublicKeyOrBundle, $payload, $aad);
        }
        return MlKemCipher::seal($recipientPublicKeyOrBundle, $payload, $aad);
    }

    public static function openAndVerify(
        string $senderSignPublicKey,
        HybridKeyPair|string $recipientPrivateKeyOrBundle,
        string $token,
        string $aad = '',
    ): string {
        if (str_starts_with($token, 'PQHYB:v1:')) {
            $raw = HybridKemCipher::open($recipientPrivateKeyOrBundle, $token, $aad);
        } elseif (str_starts_with($token, 'PQKEM:v1:')) {
            $raw = MlKemCipher::open((string)$recipientPrivateKeyOrBundle, $token, $aad);
        } else {
            throw new QuantumSafeCryptoException('Unsupported envelope token prefix.');
        }
        try {
            $obj = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        } catch (Throwable $e) {
            throw new QuantumSafeCryptoException('Malformed PQENV:v1 inner payload.', 0, $e);
        }
        if (($obj['v'] ?? null) !== 1 || !is_string($obj['pt'] ?? null) || !is_string($obj['sig'] ?? null)) {
            throw new QuantumSafeCryptoException('Invalid PQENV:v1 payload schema.');
        }
        $pt = Encoding::b64uDecode($obj['pt']);
        if (!MlDsaSigner::verifyToken($senderSignPublicKey, self::envelopeTranscript($pt, $aad), $obj['sig'])) {
            throw new QuantumSafeCryptoException('ML-DSA signature verification failed inside PQENV:v1 envelope.');
        }
        return $pt;
    }
}

if (PHP_SAPI === 'cli' && realpath((string)($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__ && in_array('--rpc', $argv ?? [], true)) {
    try {
        $req = json_decode((string)stream_get_contents(STDIN), true, 32, JSON_THROW_ON_ERROR);
        $op = (string)($req['op'] ?? '');
        $aad = Encoding::b64uDecode((string)($req['aad_b64u'] ?? ''));
        $out = match ($op) {
            'sym_encrypt' => ['token' => SymmetricCipher::encrypt((string)$req['key'], Encoding::b64uDecode((string)$req['pt_b64u']), $aad)],
            'sym_decrypt' => ['pt_b64u' => Encoding::b64uEncode(SymmetricCipher::decrypt((string)$req['key'], (string)$req['token'], $aad))],
            'blind_index' => ['index' => SymmetricCipher::blindIndex((string)$req['key'], (string)$req['value'], (string)($req['context'] ?? 'default'))],
            'kem_keygen'  => MlKemCipher::generateKeyPair((string)($req['algorithm'] ?? 'ML-KEM-768'))->toArray(),
            'kem_seal'    => ['token' => MlKemCipher::seal((string)$req['public_key_pem'], Encoding::b64uDecode((string)$req['pt_b64u']), $aad)],
            'kem_open'    => ['pt_b64u' => Encoding::b64uEncode(MlKemCipher::open((string)$req['private_key_pem'], (string)$req['token'], $aad))],
            'hyb_keygen'  => (static function (HybridKeyPair $kp): array {
                return ['public_bundle' => $kp->publicBundleJson(), 'private_bundle' => $kp->privateBundleJson()];
            })(HybridKemCipher::generateKeyPair((string)($req['algorithm'] ?? 'P384-ML-KEM-768'))),
            'hyb_seal'    => ['token' => HybridKemCipher::seal((string)$req['public_bundle'], Encoding::b64uDecode((string)$req['pt_b64u']), $aad)],
            'hyb_open'    => ['pt_b64u' => Encoding::b64uEncode(HybridKemCipher::open((string)$req['private_bundle'], (string)$req['token'], $aad))],
            'dsa_keygen'  => MlDsaSigner::generateKeyPair((string)($req['algorithm'] ?? 'ML-DSA-65'))->toArray(),
            'dsa_sign'    => ['token' => MlDsaSigner::signToken((string)$req['private_key_pem'], Encoding::b64uDecode((string)$req['msg_b64u']))],
            'dsa_verify'  => ['valid' => MlDsaSigner::verifyToken((string)$req['public_key_pem'], Encoding::b64uDecode((string)$req['msg_b64u']), (string)$req['token'])],
            'sign_and_seal' => ['token' => QuantumSafeCrypto::signAndSeal((string)$req['sender_private_pem'], (string)$req['recipient_public'], Encoding::b64uDecode((string)$req['pt_b64u']), $aad)],
            'open_and_verify' => ['pt_b64u' => Encoding::b64uEncode(QuantumSafeCrypto::openAndVerify((string)$req['sender_public_pem'], (string)$req['recipient_private'], (string)$req['token'], $aad))],
            default => throw new QuantumSafeCryptoException("Unknown op: {$op}"),
        };
        echo json_encode(['ok' => true, 'backend' => QuantumSafeCrypto::backendMode()] + $out, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    } catch (Throwable $e) {
        echo json_encode(['ok' => false, 'error' => $e->getMessage()], JSON_UNESCAPED_SLASHES);
        exit(1);
    }
}
