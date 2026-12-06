package com.quantumsafe.crypto;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Quantum-Safe Cryptography Library for Java / JDK 24+ (SPEC v1).
 *
 * <p>Zero external runtime dependencies — backed by JDK 24+ JEP 496 (ML-KEM),
 * JEP 497 (ML-DSA), NIST P-384 ECDH, HKDF-SHA-384 (RFC 5869), HMAC-SHA-384,
 * and AES-256-GCM. Wire-compatible with Python, Node.js, PHP, C# (.NET 10),
 * Rust, PowerShell, and Bash implementations.
 */
public final class QuantumSafeCrypto {

    public static final String PQENC_PREFIX = "PQENC:v1:";
    public static final String PQBIDX_PREFIX = "PQBIDX:v1:";
    public static final String PQKEM_PREFIX = "PQKEM:v1:";
    public static final String PQHYB_PREFIX = "PQHYB:v1:";
    public static final String PQSIG_PREFIX = "PQSIG:v1:";

    private static final int NONCE_LEN = 12;
    private static final int TAG_LEN = 16;
    private static final int KEY_LEN = 32;
    private static final int SALT_LEN = 32;
    private static final int P384_POINT_LEN = 97;
    private static final int P384_SECRET_LEN = 48;

    private static final HexFormat HEX = HexFormat.of();
    private static final Base64.Encoder B64U_ENC = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64U_DEC = Base64.getUrlDecoder();
    private static final Base64.Encoder B64_STD_ENC = Base64.getEncoder();
    private static final Base64.Decoder B64_STD_DEC = Base64.getDecoder();
    private static final SecureRandom RNG = new SecureRandom();
    private static final Pattern B64U_PATTERN = Pattern.compile("^[A-Za-z0-9_-]+=*$");
    private static final Pattern HEX64_PATTERN = Pattern.compile("^[0-9a-fA-F]{64}$");
    private static final Pattern B64_CHARS_PATTERN = Pattern.compile("^[A-Za-z0-9+/=_-]+$");

    private static final byte[] P384_SPKI_HEADER =
            HEX.parseHex("3076301006072a8648ce3d020106052b81040022036200");

    private static final Map<String, String> OID_HEX_TO_ALG = Map.of(
            "0609608648016503040402", "ML-KEM-768",
            "0609608648016503040403", "ML-KEM-1024",
            "0609608648016503040312", "ML-DSA-65",
            "0609608648016503040313", "ML-DSA-87"
    );

    private static final Map<String, Integer> MLKEM_CT_LENS = Map.of(
            "ML-KEM-768", 1088,
            "ML-KEM-1024", 1568
    );

    private static final Map<String, Integer> MLDSA_SIG_LENS = Map.of(
            "ML-DSA-65", 3309,
            "ML-DSA-87", 4627
    );

    private static final Map<String, String> HYBRID_MAP = Map.of(
            "P384-ML-KEM-768", "ML-KEM-768",
            "P384-ML-KEM-1024", "ML-KEM-1024"
    );

    private final String kemAlgorithm;
    private final String hybridAlgorithm;
    private final String sigAlgorithm;

    public QuantumSafeCrypto() {
        this("ML-KEM-768", "P384-ML-KEM-768", "ML-DSA-65");
    }

    public QuantumSafeCrypto(String kemAlgorithm, String hybridAlgorithm, String sigAlgorithm) {
        if (!MLKEM_CT_LENS.containsKey(kemAlgorithm)) {
            throw new QuantumSafeCryptoException("Unsupported ML-KEM algorithm: " + kemAlgorithm);
        }
        if (!HYBRID_MAP.containsKey(hybridAlgorithm)) {
            throw new QuantumSafeCryptoException("Unsupported hybrid algorithm: " + hybridAlgorithm);
        }
        if (!MLDSA_SIG_LENS.containsKey(sigAlgorithm)) {
            throw new QuantumSafeCryptoException("Unsupported ML-DSA algorithm: " + sigAlgorithm);
        }
        this.kemAlgorithm = kemAlgorithm;
        this.hybridAlgorithm = hybridAlgorithm;
        this.sigAlgorithm = sigAlgorithm;
    }

    public static final class QuantumSafeCryptoException extends RuntimeException {
        public QuantumSafeCryptoException(String message) { super(message); }
        public QuantumSafeCryptoException(String message, Throwable cause) { super(message, cause); }
    }

    public record PqcKeyPair(String algorithm, String publicKeyPem, String privateKeyPem) {}

    public record KemEncapsulation(String algorithm, byte[] ciphertext, byte[] sharedSecret) {}

    public record HybridKeyPair(
            String algorithm,
            String mlkemAlgorithm,
            String ecCurve,
            String mlkemPublicPem,
            String mlkemPrivatePem,
            String ecPublicPem,
            String ecPrivatePem
    ) {
        public String publicBundleJson() {
            return "{"
                    + "\"version\":1,"
                    + "\"algorithm\":" + jsonString(algorithm) + ","
                    + "\"mlkem_algorithm\":" + jsonString(mlkemAlgorithm) + ","
                    + "\"ec_curve\":\"P-384\","
                    + "\"mlkem_public_pem\":" + jsonString(mlkemPublicPem) + ","
                    + "\"ec_public_pem\":" + jsonString(ecPublicPem)
                    + "}";
        }

        public String privateBundleJson() {
            return "{"
                    + "\"version\":1,"
                    + "\"algorithm\":" + jsonString(algorithm) + ","
                    + "\"mlkem_algorithm\":" + jsonString(mlkemAlgorithm) + ","
                    + "\"ec_curve\":\"P-384\","
                    + "\"mlkem_public_pem\":" + jsonString(mlkemPublicPem) + ","
                    + "\"mlkem_private_pem\":" + jsonString(mlkemPrivatePem) + ","
                    + "\"ec_public_pem\":" + jsonString(ecPublicPem) + ","
                    + "\"ec_private_pem\":" + jsonString(ecPrivatePem)
                    + "}";
        }

        public static HybridKeyPair fromBundleJson(String json) {
            Map<String, String> fields = parseFlatJsonObject(json);
            String alg = fields.getOrDefault("algorithm", "");
            String mlkemAlg = HYBRID_MAP.get(alg);
            if (mlkemAlg == null) {
                throw new QuantumSafeCryptoException("Unsupported hybrid algorithm: " + alg);
            }
            return new HybridKeyPair(
                    alg,
                    mlkemAlg,
                    "P-384",
                    fields.getOrDefault("mlkem_public_pem", ""),
                    fields.getOrDefault("mlkem_private_pem", ""),
                    fields.getOrDefault("ec_public_pem", ""),
                    fields.getOrDefault("ec_private_pem", "")
            );
        }
    }

    // ---- Encoding & internal helpers ----

    public static String b64uEncode(byte[] data) {
        return B64U_ENC.encodeToString(data);
    }

    public static byte[] b64uDecode(String text) {
        if (text == null) throw new QuantumSafeCryptoException("Null base64url string.");
        String s = text.trim();
        if (s.isEmpty()) return new byte[0];
        if (!B64U_PATTERN.matcher(s).matches()) {
            throw new QuantumSafeCryptoException("Invalid base64url characters.");
        }
        try {
            return B64U_DEC.decode(s.replaceAll("=+$", ""));
        } catch (IllegalArgumentException ex) {
            throw new QuantumSafeCryptoException("Invalid base64url payload.", ex);
        }
    }

    public static void zeroize(byte[] buf) {
        if (buf != null) Arrays.fill(buf, (byte) 0);
    }

    private static byte[] randomBytes(int len) {
        byte[] out = new byte[len];
        RNG.nextBytes(out);
        return out;
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        for (byte[] p : parts) bos.writeBytes(p);
        return bos.toByteArray();
    }

    private static byte[] padLeft(byte[] src, int len) {
        if (src.length == len) return src;
        if (src.length > len) {
            throw new QuantumSafeCryptoException("Byte array length exceeds " + len);
        }
        byte[] out = new byte[len];
        System.arraycopy(src, 0, out, len - src.length, src.length);
        return out;
    }

    private static String derToPem(byte[] der, String label) {
        String b64 = B64_STD_ENC.encodeToString(der);
        StringBuilder sb = new StringBuilder();
        sb.append("-----BEGIN ").append(label).append("-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END ").append(label).append("-----\n");
        return sb.toString();
    }

    private static byte[] pemToDer(String pem) {
        if (pem == null || pem.isBlank()) {
            throw new QuantumSafeCryptoException("Empty PEM key.");
        }
        StringBuilder b64 = new StringBuilder();
        for (String line : pem.split("\\R")) {
            String t = line.trim();
            if (!t.isEmpty() && !t.startsWith("-----BEGIN ") && !t.startsWith("-----END ")) {
                b64.append(t);
            }
        }
        if (b64.isEmpty()) {
            throw new QuantumSafeCryptoException("Malformed PEM block.");
        }
        try {
            return B64_STD_DEC.decode(b64.toString());
        } catch (IllegalArgumentException ex) {
            throw new QuantumSafeCryptoException("Invalid PEM base64.", ex);
        }
    }

    private static String detectPqcAlgorithm(byte[] der) {
        int headLen = Math.min(der.length, 32);
        String headHex = HEX.formatHex(der, 0, headLen);
        for (Map.Entry<String, String> e : OID_HEX_TO_ALG.entrySet()) {
            if (headHex.contains(e.getKey())) {
                return e.getValue();
            }
        }
        throw new QuantumSafeCryptoException("Unable to identify NIST PQC algorithm OID from key DER.");
    }

    private static String jsonString(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        return sb.append('"').toString();
    }

    /** Minimal strict parser for flat JSON objects containing string or integer values. */
    private static Map<String, String> parseFlatJsonObject(String json) {
        if (json == null) throw new QuantumSafeCryptoException("Null JSON object.");
        String s = json.trim();
        if (!s.startsWith("{") || !s.endsWith("}")) {
            throw new QuantumSafeCryptoException("Malformed JSON object.");
        }
        Map<String, String> out = new LinkedHashMap<>();
        int i = 1;
        int end = s.length() - 1;
        while (i < end) {
            while (i < end && Character.isWhitespace(s.charAt(i))) i++;
            if (i >= end) break;
            if (s.charAt(i) != '"') throw new QuantumSafeCryptoException("Expected JSON key string.");
            int[] next = new int[1];
            String key = readJsonString(s, i, next);
            i = next[0];
            while (i < end && Character.isWhitespace(s.charAt(i))) i++;
            if (i >= end || s.charAt(i) != ':') throw new QuantumSafeCryptoException("Expected ':' in JSON.");
            i++;
            while (i < end && Character.isWhitespace(s.charAt(i))) i++;
            if (i >= end) throw new QuantumSafeCryptoException("Unexpected end of JSON.");
            if (s.charAt(i) == '"') {
                String val = readJsonString(s, i, next);
                out.put(key, val);
                i = next[0];
            } else {
                int start = i;
                while (i < end && s.charAt(i) != ',' && !Character.isWhitespace(s.charAt(i))) i++;
                out.put(key, s.substring(start, i));
            }
            while (i < end && Character.isWhitespace(s.charAt(i))) i++;
            if (i < end) {
                if (s.charAt(i) != ',') throw new QuantumSafeCryptoException("Expected ',' in JSON.");
                i++;
            }
        }
        return out;
    }

    private static String readJsonString(String s, int startQuote, int[] outNext) {
        StringBuilder sb = new StringBuilder();
        int i = startQuote + 1;
        while (i < s.length()) {
            char c = s.charAt(i++);
            if (c == '"') {
                outNext[0] = i;
                return sb.toString();
            }
            if (c == '\\') {
                if (i >= s.length()) throw new QuantumSafeCryptoException("Unterminated escape in JSON.");
                char e = s.charAt(i++);
                switch (e) {
                    case '"', '\\', '/' -> sb.append(e);
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (i + 4 > s.length()) throw new QuantumSafeCryptoException("Bad unicode escape.");
                        sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        i += 4;
                    }
                    default -> throw new QuantumSafeCryptoException("Unsupported JSON escape: \\" + e);
                }
            } else {
                sb.append(c);
            }
        }
        throw new QuantumSafeCryptoException("Unterminated JSON string.");
    }

    // ---- 1. SymmetricCipher ----

    public static final class SymmetricCipher {
        private SymmetricCipher() {}

        public record RawCiphertext(byte[] nonce, byte[] tag, byte[] ciphertext) {}

        public static byte[] generateKey() { return randomBytes(KEY_LEN); }

        public static String generateKeyHex() { return HEX.formatHex(generateKey()); }

        /** RFC 5869 HKDF-SHA-384. */
        public static byte[] deriveKey(byte[] ikm, byte[] salt, byte[] info, int length) {
            if (length <= 0 || length > 255 * 48) {
                throw new QuantumSafeCryptoException("Invalid HKDF-SHA-384 output length: " + length);
            }
            byte[] actualSalt = (salt == null || salt.length == 0) ? new byte[48] : salt;
            byte[] prk = null;
            byte[] t = new byte[0];
            try {
                prk = hmacSha384(actualSalt, ikm);
                byte[] okm = new byte[length];
                int n = (length + 47) / 48;
                int offset = 0;
                for (int i = 1; i <= n; i++) {
                    Mac mac = Mac.getInstance("HmacSHA384");
                    mac.init(new SecretKeySpec(prk, "HmacSHA384"));
                    mac.update(t);
                    if (info != null) mac.update(info);
                    mac.update((byte) i);
                    t = mac.doFinal();
                    int copyLen = Math.min(t.length, length - offset);
                    System.arraycopy(t, 0, okm, offset, copyLen);
                    offset += copyLen;
                }
                return okm;
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("HKDF-SHA-384 failed.", ex);
            } finally {
                zeroize(prk);
                zeroize(t);
            }
        }

        private static byte[] hmacSha384(byte[] key, byte[] data) throws GeneralSecurityException {
            Mac mac = Mac.getInstance("HmacSHA384");
            mac.init(new SecretKeySpec(key, "HmacSHA384"));
            return mac.doFinal(data);
        }

        public static byte[] normalizeKey(byte[] rawKey) {
            if (rawKey != null && rawKey.length == KEY_LEN) {
                return Arrays.copyOf(rawKey, KEY_LEN);
            }
            if (rawKey == null) throw new QuantumSafeCryptoException("Key cannot be null.");
            return normalizeKey(new String(rawKey, StandardCharsets.UTF_8));
        }

        public static byte[] normalizeKey(String rawKey) {
            String trimmed = rawKey == null ? "" : rawKey.trim();
            if (trimmed.isEmpty()) throw new QuantumSafeCryptoException("Symmetric key cannot be empty.");
            if (HEX64_PATTERN.matcher(trimmed).matches()) {
                return HEX.parseHex(trimmed);
            }
            if ((trimmed.length() == 43 || trimmed.length() == 44) && B64_CHARS_PATTERN.matcher(trimmed).matches()) {
                String std = trimmed.replace('-', '+').replace('_', '/');
                int pad = (4 - (std.length() % 4)) % 4;
                try {
                    byte[] dec = B64_STD_DEC.decode(std + "=".repeat(pad));
                    if (dec.length == KEY_LEN) return dec;
                } catch (IllegalArgumentException ignored) {}
            }
            return deriveKey(
                    trimmed.getBytes(StandardCharsets.UTF_8),
                    new byte[0],
                    "PQC-SYM-KEY:v1".getBytes(StandardCharsets.US_ASCII),
                    KEY_LEN
            );
        }

        public static byte[] sha384(byte[] data) {
            try {
                return MessageDigest.getInstance("SHA-384").digest(data == null ? new byte[0] : data);
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("SHA-384 unavailable.", ex);
            }
        }

        public static byte[] sha3_256(byte[] data) {
            try {
                return MessageDigest.getInstance("SHA3-256").digest(data == null ? new byte[0] : data);
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("SHA3-256 unavailable.", ex);
            }
        }

        public static boolean constantTimeEquals(byte[] a, byte[] b) {
            return MessageDigest.isEqual(a, b);
        }

        public static RawCiphertext encryptRaw(byte[] key, byte[] plaintext, byte[] aad) {
            byte[] normKey = normalizeKey(key);
            try {
                byte[] nonce = randomBytes(NONCE_LEN);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(normKey, "AES"), new GCMParameterSpec(TAG_LEN * 8, nonce));
                if (aad != null && aad.length > 0) cipher.updateAAD(aad);
                byte[] ctAndTag = cipher.doFinal(plaintext);
                int ctLen = ctAndTag.length - TAG_LEN;
                return new RawCiphertext(
                        nonce,
                        Arrays.copyOfRange(ctAndTag, ctLen, ctAndTag.length),
                        Arrays.copyOfRange(ctAndTag, 0, ctLen)
                );
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("AES-256-GCM encryption failed.", ex);
            } finally {
                zeroize(normKey);
            }
        }

        public static byte[] decryptRaw(byte[] key, byte[] nonce, byte[] tag, byte[] ciphertext, byte[] aad) {
            if (nonce.length != NONCE_LEN || tag.length != TAG_LEN) {
                throw new QuantumSafeCryptoException("Invalid AES-256-GCM nonce or authentication tag length.");
            }
            byte[] normKey = normalizeKey(key);
            try {
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(normKey, "AES"), new GCMParameterSpec(TAG_LEN * 8, nonce));
                if (aad != null && aad.length > 0) cipher.updateAAD(aad);
                return cipher.doFinal(concat(ciphertext, tag));
            } catch (AEADBadTagException ex) {
                throw new QuantumSafeCryptoException("AES-256-GCM authentication tag verification failed.", ex);
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("AES-256-GCM decryption failed.", ex);
            } finally {
                zeroize(normKey);
            }
        }

        public static String encrypt(String key, byte[] plaintext, byte[] aad) {
            return encrypt(normalizeKey(key), plaintext, aad);
        }

        public static String encrypt(byte[] key, byte[] plaintext, byte[] aad) {
            RawCiphertext raw = encryptRaw(key, plaintext, aad);
            return PQENC_PREFIX + b64uEncode(concat(raw.nonce(), raw.tag(), raw.ciphertext()));
        }

        public static byte[] decrypt(String key, String token, byte[] aad) {
            return decrypt(normalizeKey(key), token, aad);
        }

        public static byte[] decrypt(byte[] key, String token, byte[] aad) {
            if (token == null || !token.startsWith(PQENC_PREFIX)) {
                throw new QuantumSafeCryptoException("Token does not start with 'PQENC:v1:'.");
            }
            byte[] raw = b64uDecode(token.substring(PQENC_PREFIX.length()));
            if (raw.length < NONCE_LEN + TAG_LEN) {
                throw new QuantumSafeCryptoException("Truncated PQENC:v1 token.");
            }
            return decryptRaw(
                    key,
                    Arrays.copyOfRange(raw, 0, NONCE_LEN),
                    Arrays.copyOfRange(raw, NONCE_LEN, NONCE_LEN + TAG_LEN),
                    Arrays.copyOfRange(raw, NONCE_LEN + TAG_LEN, raw.length),
                    aad
            );
        }

        public static String blindIndex(byte[] key, String value, String context) {
            byte[] master = normalizeKey(key);
            String ctx = (context == null || context.isEmpty()) ? "default" : context;
            byte[] idxKey = deriveKey(master, new byte[0], ("PQBIDX:v1:" + ctx).getBytes(StandardCharsets.UTF_8), 48);
            try {
                byte[] norm = (value == null ? "" : value.trim().toLowerCase(Locale.ROOT)).getBytes(StandardCharsets.UTF_8);
                byte[] digest = hmacSha384(idxKey, norm);
                return PQBIDX_PREFIX + HEX.formatHex(digest, 0, 32);
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("HMAC-SHA-384 failed.", ex);
            } finally {
                zeroize(master);
                zeroize(idxKey);
            }
        }
    }

    // ---- 2. MlKemCipher (JEP 496) ----

    public static final class MlKemCipher {
        private MlKemCipher() {}

        public static PqcKeyPair generateKeyPair(String algorithm) {
            if (!MLKEM_CT_LENS.containsKey(algorithm)) {
                throw new QuantumSafeCryptoException("Unsupported ML-KEM algorithm: " + algorithm);
            }
            try {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance(algorithm);
                KeyPair kp = kpg.generateKeyPair();
                byte[] p8 = kp.getPrivate().getEncoded();
                try {
                    return new PqcKeyPair(
                            algorithm,
                            derToPem(kp.getPublic().getEncoded(), "PUBLIC KEY"),
                            derToPem(p8, "PRIVATE KEY")
                    );
                } finally {
                    zeroize(p8);
                }
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("ML-KEM keygen failed (requires JDK 24+ JEP 496).", ex);
            }
        }

        public static KemEncapsulation encapsulate(String publicKeyPem) {
            byte[] der = pemToDer(publicKeyPem);
            String alg = detectPqcAlgorithm(der);
            if (!MLKEM_CT_LENS.containsKey(alg)) {
                throw new QuantumSafeCryptoException("Key is " + alg + ", expected ML-KEM.");
            }
            try {
                PublicKey pub = KeyFactory.getInstance("ML-KEM").generatePublic(new X509EncodedKeySpec(der));
                KEM kem = KEM.getInstance("ML-KEM");
                KEM.Encapsulated enc = kem.newEncapsulator(pub).encapsulate(0, 32, "Generic");
                return new KemEncapsulation(alg, enc.encapsulation(), enc.key().getEncoded());
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("ML-KEM encapsulation failed.", ex);
            }
        }

        public static byte[] decapsulate(String privateKeyPem, byte[] ciphertext) {
            byte[] der = pemToDer(privateKeyPem);
            try {
                String alg = detectPqcAlgorithm(der);
                Integer expectedCt = MLKEM_CT_LENS.get(alg);
                if (expectedCt == null) throw new QuantumSafeCryptoException("Key is " + alg + ", expected ML-KEM.");
                if (ciphertext.length != expectedCt) {
                    throw new QuantumSafeCryptoException("Invalid " + alg + " ciphertext length.");
                }
                PrivateKey priv = KeyFactory.getInstance("ML-KEM").generatePrivate(new PKCS8EncodedKeySpec(der));
                KEM kem = KEM.getInstance("ML-KEM");
                SecretKey secret = kem.newDecapsulator(priv).decapsulate(ciphertext, 0, 32, "Generic");
                return secret.getEncoded();
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("ML-KEM decapsulation failed.", ex);
            } finally {
                zeroize(der);
            }
        }

        public static String seal(String publicKeyPem, byte[] plaintext, byte[] aad) {
            KemEncapsulation encap = encapsulate(publicKeyPem);
            byte[] aesKey = null;
            try {
                byte[] salt = randomBytes(SALT_LEN);
                aesKey = SymmetricCipher.deriveKey(
                        encap.sharedSecret(),
                        salt,
                        ("PQKEM:v1:" + encap.algorithm()).getBytes(StandardCharsets.US_ASCII),
                        KEY_LEN
                );
                byte[] boundAad = concat(
                        ("PQKEM:v1:" + encap.algorithm() + ":").getBytes(StandardCharsets.US_ASCII),
                        salt,
                        encap.ciphertext(),
                        SymmetricCipher.sha384(aad)
                );
                SymmetricCipher.RawCiphertext rc = SymmetricCipher.encryptRaw(aesKey, plaintext, boundAad);
                return String.join(":",
                        "PQKEM", "v1", encap.algorithm(),
                        b64uEncode(salt),
                        b64uEncode(encap.ciphertext()),
                        b64uEncode(rc.nonce()),
                        b64uEncode(rc.tag()),
                        b64uEncode(rc.ciphertext()));
            } finally {
                zeroize(encap.sharedSecret());
                zeroize(aesKey);
            }
        }

        public static byte[] open(String privateKeyPem, String token, byte[] aad) {
            String[] parts = token == null ? new String[0] : token.split(":", -1);
            if (parts.length != 8 || !"PQKEM".equals(parts[0]) || !"v1".equals(parts[1])) {
                throw new QuantumSafeCryptoException("Invalid PQKEM:v1 token format.");
            }
            String alg = parts[2];
            Integer expectedCt = MLKEM_CT_LENS.get(alg);
            if (expectedCt == null) throw new QuantumSafeCryptoException("Unsupported PQKEM algorithm: " + alg);
            byte[] keyDer = pemToDer(privateKeyPem);
            String keyAlg = detectPqcAlgorithm(keyDer);
            zeroize(keyDer);
            if (!alg.equals(keyAlg)) {
                throw new QuantumSafeCryptoException("Key algorithm mismatch: token=" + alg + ", key=" + keyAlg);
            }
            byte[] salt = b64uDecode(parts[3]);
            byte[] kemCt = b64uDecode(parts[4]);
            byte[] nonce = b64uDecode(parts[5]);
            byte[] tag = b64uDecode(parts[6]);
            byte[] ct = b64uDecode(parts[7]);
            if (salt.length != SALT_LEN || kemCt.length != expectedCt) {
                throw new QuantumSafeCryptoException("Invalid PQKEM:v1 salt or ciphertext length.");
            }
            byte[] ss = decapsulate(privateKeyPem, kemCt);
            byte[] aesKey = null;
            try {
                aesKey = SymmetricCipher.deriveKey(
                        ss, salt, ("PQKEM:v1:" + alg).getBytes(StandardCharsets.US_ASCII), KEY_LEN);
                byte[] boundAad = concat(
                        ("PQKEM:v1:" + alg + ":").getBytes(StandardCharsets.US_ASCII),
                        salt, kemCt, SymmetricCipher.sha384(aad));
                return SymmetricCipher.decryptRaw(aesKey, nonce, tag, ct, boundAad);
            } finally {
                zeroize(ss);
                zeroize(aesKey);
            }
        }
    }

    // ---- 3. HybridKemCipher (P-384 + ML-KEM) ----

    public static final class HybridKemCipher {
        private HybridKemCipher() {}

        private static byte[] extractPoint97(byte[] spkiDer) {
            if (spkiDer.length != P384_SPKI_HEADER.length + P384_POINT_LEN
                    || !Arrays.equals(spkiDer, 0, P384_SPKI_HEADER.length, P384_SPKI_HEADER, 0, P384_SPKI_HEADER.length)
                    || spkiDer[P384_SPKI_HEADER.length] != 0x04) {
                throw new QuantumSafeCryptoException("EC public key must be an uncompressed NIST P-384 key.");
            }
            return Arrays.copyOfRange(spkiDer, P384_SPKI_HEADER.length, spkiDer.length);
        }

        private static byte[] ecdhP384(PrivateKey priv, PublicKey pub) throws GeneralSecurityException {
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(priv);
            ka.doPhase(pub, true);
            return padLeft(ka.generateSecret(), P384_SECRET_LEN);
        }

        public static HybridKeyPair generateKeyPair(String algorithm) {
            String mlkemAlg = HYBRID_MAP.get(algorithm);
            if (mlkemAlg == null) {
                throw new QuantumSafeCryptoException("Unsupported hybrid algorithm: " + algorithm);
            }
            PqcKeyPair pq = MlKemCipher.generateKeyPair(mlkemAlg);
            try {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
                kpg.initialize(new ECGenParameterSpec("secp384r1"), RNG);
                KeyPair ec = kpg.generateKeyPair();
                byte[] ecP8 = ec.getPrivate().getEncoded();
                try {
                    return new HybridKeyPair(
                            algorithm, mlkemAlg, "P-384",
                            pq.publicKeyPem(), pq.privateKeyPem(),
                            derToPem(ec.getPublic().getEncoded(), "PUBLIC KEY"),
                            derToPem(ecP8, "PRIVATE KEY")
                    );
                } finally {
                    zeroize(ecP8);
                }
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("P-384 keygen failed.", ex);
            }
        }

        public static String seal(String recipientBundleJson, byte[] plaintext, byte[] aad) {
            HybridKeyPair b = HybridKeyPair.fromBundleJson(recipientBundleJson);
            byte[] rcptSpki = pemToDer(b.ecPublicPem());
            byte[] rcptPub97 = extractPoint97(rcptSpki);
            KemEncapsulation encap = MlKemCipher.encapsulate(b.mlkemPublicPem());
            if (!encap.algorithm().equals(b.mlkemAlgorithm())) {
                throw new QuantumSafeCryptoException("Hybrid bundle ML-KEM algorithm mismatch.");
            }
            byte[] ecSs = null;
            byte[] ikm = null;
            byte[] aesKey = null;
            try {
                PublicKey rcptEcPub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(rcptSpki));
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
                kpg.initialize(new ECGenParameterSpec("secp384r1"), RNG);
                KeyPair eph = kpg.generateKeyPair();
                byte[] ephPub97 = extractPoint97(eph.getPublic().getEncoded());

                ecSs = ecdhP384(eph.getPrivate(), rcptEcPub);
                byte[] salt = randomBytes(SALT_LEN);
                ikm = concat(encap.sharedSecret(), ecSs);
                byte[] info = concat(
                        ("PQHYB:v1:" + b.algorithm() + ":").getBytes(StandardCharsets.US_ASCII),
                        SymmetricCipher.sha384(concat(ephPub97, rcptPub97, encap.ciphertext())));
                aesKey = SymmetricCipher.deriveKey(ikm, salt, info, KEY_LEN);
                byte[] boundAad = concat(
                        ("PQHYB:v1:" + b.algorithm() + ":").getBytes(StandardCharsets.US_ASCII),
                        salt, ephPub97, encap.ciphertext(), SymmetricCipher.sha384(aad));
                SymmetricCipher.RawCiphertext rc = SymmetricCipher.encryptRaw(aesKey, plaintext, boundAad);
                return String.join(":",
                        "PQHYB", "v1", b.algorithm(),
                        b64uEncode(salt),
                        b64uEncode(ephPub97),
                        b64uEncode(encap.ciphertext()),
                        b64uEncode(rc.nonce()),
                        b64uEncode(rc.tag()),
                        b64uEncode(rc.ciphertext()));
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("Hybrid P-384 seal failed.", ex);
            } finally {
                zeroize(encap.sharedSecret());
                zeroize(ecSs);
                zeroize(ikm);
                zeroize(aesKey);
            }
        }

        public static byte[] open(String recipientBundleJson, String token, byte[] aad) {
            String[] parts = token == null ? new String[0] : token.split(":", -1);
            if (parts.length != 9 || !"PQHYB".equals(parts[0]) || !"v1".equals(parts[1])) {
                throw new QuantumSafeCryptoException("Invalid PQHYB:v1 token format.");
            }
            String alg = parts[2];
            HybridKeyPair b = HybridKeyPair.fromBundleJson(recipientBundleJson);
            if (!b.algorithm().equals(alg)) {
                throw new QuantumSafeCryptoException("Hybrid algorithm mismatch: token=" + alg + ", key=" + b.algorithm());
            }
            if (b.mlkemPrivatePem().isBlank() || b.ecPrivatePem().isBlank() || b.ecPublicPem().isBlank()) {
                throw new QuantumSafeCryptoException("Hybrid private bundle must include mlkem_private_pem, ec_private_pem, and ec_public_pem.");
            }
            byte[] salt = b64uDecode(parts[3]);
            byte[] ephPub97 = b64uDecode(parts[4]);
            byte[] kemCt = b64uDecode(parts[5]);
            byte[] nonce = b64uDecode(parts[6]);
            byte[] tag = b64uDecode(parts[7]);
            byte[] ct = b64uDecode(parts[8]);
            if (salt.length != SALT_LEN || ephPub97.length != P384_POINT_LEN || ephPub97[0] != 0x04) {
                throw new QuantumSafeCryptoException("Invalid PQHYB:v1 field lengths.");
            }

            byte[] rcptPub97 = extractPoint97(pemToDer(b.ecPublicPem()));
            byte[] ecPrivDer = pemToDer(b.ecPrivatePem());
            byte[] pqSs = null;
            byte[] ecSs = null;
            byte[] ikm = null;
            byte[] aesKey = null;
            try {
                KeyFactory kf = KeyFactory.getInstance("EC");
                PrivateKey rcptEcPriv = kf.generatePrivate(new PKCS8EncodedKeySpec(ecPrivDer));
                PublicKey ephEcPub = kf.generatePublic(new X509EncodedKeySpec(concat(P384_SPKI_HEADER, ephPub97)));
                pqSs = MlKemCipher.decapsulate(b.mlkemPrivatePem(), kemCt);
                ecSs = ecdhP384(rcptEcPriv, ephEcPub);
                ikm = concat(pqSs, ecSs);
                byte[] info = concat(
                        ("PQHYB:v1:" + alg + ":").getBytes(StandardCharsets.US_ASCII),
                        SymmetricCipher.sha384(concat(ephPub97, rcptPub97, kemCt)));
                aesKey = SymmetricCipher.deriveKey(ikm, salt, info, KEY_LEN);
                byte[] boundAad = concat(
                        ("PQHYB:v1:" + alg + ":").getBytes(StandardCharsets.US_ASCII),
                        salt, ephPub97, kemCt, SymmetricCipher.sha384(aad));
                return SymmetricCipher.decryptRaw(aesKey, nonce, tag, ct, boundAad);
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("Hybrid P-384 open failed.", ex);
            } finally {
                zeroize(ecPrivDer);
                zeroize(pqSs);
                zeroize(ecSs);
                zeroize(ikm);
                zeroize(aesKey);
            }
        }
    }

    // ---- 4. MlDsaSigner (JEP 497) ----

    public static final class MlDsaSigner {
        private MlDsaSigner() {}

        public static PqcKeyPair generateKeyPair(String algorithm) {
            if (!MLDSA_SIG_LENS.containsKey(algorithm)) {
                throw new QuantumSafeCryptoException("Unsupported ML-DSA algorithm: " + algorithm);
            }
            try {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance(algorithm);
                KeyPair kp = kpg.generateKeyPair();
                byte[] p8 = kp.getPrivate().getEncoded();
                try {
                    return new PqcKeyPair(
                            algorithm,
                            derToPem(kp.getPublic().getEncoded(), "PUBLIC KEY"),
                            derToPem(p8, "PRIVATE KEY")
                    );
                } finally {
                    zeroize(p8);
                }
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("ML-DSA keygen failed (requires JDK 24+ JEP 497).", ex);
            }
        }

        public static byte[] sign(String privateKeyPem, byte[] message) {
            byte[] der = pemToDer(privateKeyPem);
            try {
                String alg = detectPqcAlgorithm(der);
                if (!MLDSA_SIG_LENS.containsKey(alg)) {
                    throw new QuantumSafeCryptoException("Key is " + alg + ", expected ML-DSA.");
                }
                PrivateKey priv = KeyFactory.getInstance("ML-DSA").generatePrivate(new PKCS8EncodedKeySpec(der));
                Signature s = Signature.getInstance("ML-DSA");
                s.initSign(priv, RNG);
                s.update(message);
                return s.sign();
            } catch (GeneralSecurityException ex) {
                throw new QuantumSafeCryptoException("ML-DSA sign failed.", ex);
            } finally {
                zeroize(der);
            }
        }

        public static boolean verify(String publicKeyPem, byte[] message, byte[] signature) {
            try {
                byte[] der = pemToDer(publicKeyPem);
                String alg = detectPqcAlgorithm(der);
                Integer expectedLen = MLDSA_SIG_LENS.get(alg);
                if (expectedLen == null || signature.length != expectedLen) return false;
                PublicKey pub = KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(der));
                Signature s = Signature.getInstance("ML-DSA");
                s.initVerify(pub);
                s.update(message);
                return s.verify(signature);
            } catch (Exception ex) {
                return false;
            }
        }

        public static String signToken(String privateKeyPem, byte[] message) {
            byte[] der = pemToDer(privateKeyPem);
            String alg = detectPqcAlgorithm(der);
            zeroize(der);
            return "PQSIG:v1:" + alg + ":" + b64uEncode(sign(privateKeyPem, message));
        }

        public static boolean verifyToken(String publicKeyPem, byte[] message, String token) {
            if (token == null) return false;
            String[] parts = token.split(":", -1);
            if (parts.length != 4 || !"PQSIG".equals(parts[0]) || !"v1".equals(parts[1])) return false;
            try {
                String keyAlg = detectPqcAlgorithm(pemToDer(publicKeyPem));
                if (!keyAlg.equals(parts[2])) return false;
                return verify(publicKeyPem, message, b64uDecode(parts[3]));
            } catch (Exception ex) {
                return false;
            }
        }
    }

    // ---- 5. Unified Facade ----

    public PqcKeyPair generateKemKeyPair() { return MlKemCipher.generateKeyPair(kemAlgorithm); }
    public HybridKeyPair generateHybridKeyPair() { return HybridKemCipher.generateKeyPair(hybridAlgorithm); }
    public PqcKeyPair generateSigningKeyPair() { return MlDsaSigner.generateKeyPair(sigAlgorithm); }

    private static byte[] envelopeTranscript(byte[] plaintext, byte[] aad) {
        return concat("PQENV:v1:".getBytes(StandardCharsets.US_ASCII), SymmetricCipher.sha384(aad), plaintext);
    }

    public static String signAndSeal(
            String senderSignPrivatePem,
            String recipientPublicOrBundle,
            byte[] plaintext,
            byte[] aad
    ) {
        String sig = MlDsaSigner.signToken(senderSignPrivatePem, envelopeTranscript(plaintext, aad));
        String json = "{\"v\":1,\"pt\":" + jsonString(b64uEncode(plaintext)) + ",\"sig\":" + jsonString(sig) + "}";
        byte[] payload = json.getBytes(StandardCharsets.UTF_8);
        return recipientPublicOrBundle.stripLeading().startsWith("{")
                ? HybridKemCipher.seal(recipientPublicOrBundle, payload, aad)
                : MlKemCipher.seal(recipientPublicOrBundle, payload, aad);
    }

    public static byte[] openAndVerify(
            String senderSignPublicPem,
            String recipientPrivateOrBundle,
            String token,
            byte[] aad
    ) {
        byte[] raw;
        if (token.startsWith(PQHYB_PREFIX)) {
            raw = HybridKemCipher.open(recipientPrivateOrBundle, token, aad);
        } else if (token.startsWith(PQKEM_PREFIX)) {
            raw = MlKemCipher.open(recipientPrivateOrBundle, token, aad);
        } else {
            throw new QuantumSafeCryptoException("Unsupported envelope token prefix.");
        }
        Map<String, String> env = parseFlatJsonObject(new String(raw, StandardCharsets.UTF_8));
        if (!"1".equals(env.get("v")) || !env.containsKey("pt") || !env.containsKey("sig")) {
            throw new QuantumSafeCryptoException("Invalid PQENV:v1 payload schema.");
        }
        byte[] pt = b64uDecode(env.get("pt"));
        if (!MlDsaSigner.verifyToken(senderSignPublicPem, envelopeTranscript(pt, aad), env.get("sig"))) {
            throw new QuantumSafeCryptoException("ML-DSA signature verification failed inside PQENV:v1 envelope.");
        }
        return pt;
    }
}
