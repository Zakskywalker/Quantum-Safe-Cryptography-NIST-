package com.quantumsafe.crypto;

import com.quantumsafe.crypto.QuantumSafeCrypto.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Self-contained test runner for Java QuantumSafeCrypto (requires JDK 24+ JEP 496 & 497).
 * Run with:
 *   javac -d out src/main/java/com/quantumsafe/crypto/QuantumSafeCrypto.java \
 *                src/test/java/com/quantumsafe/crypto/QuantumSafeCryptoTest.java
 *   java -cp out com.quantumsafe.crypto.QuantumSafeCryptoTest
 */
public final class QuantumSafeCryptoTest {

    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError("[FAIL] " + msg);
    }

    private static void checkThrows(Runnable r, String msg) {
        try {
            r.run();
        } catch (QuantumSafeCryptoException expected) {
            return;
        }
        throw new AssertionError("[FAIL] Expected QuantumSafeCryptoException: " + msg);
    }

    public static void main(String[] args) {
        // 1. Symmetric AES-256-GCM
        String keyHex = SymmetricCipher.generateKeyHex();
        byte[] msg = "Top-secret post-quantum payload".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "tenant=42".getBytes(StandardCharsets.UTF_8);
        String tok = SymmetricCipher.encrypt(keyHex, msg, aad);
        check(tok.startsWith("PQENC:v1:"), "PQENC prefix");
        check(Arrays.equals(SymmetricCipher.decrypt(keyHex, tok, aad), msg), "PQENC roundtrip");
        checkThrows(() -> SymmetricCipher.decrypt(keyHex, tok, "bad".getBytes(StandardCharsets.UTF_8)), "bad AAD");
        System.out.println("[PASS] symmetric AES-256-GCM");

        // 2. Blind index
        byte[] rawKey = SymmetricCipher.generateKey();
        String i1 = SymmetricCipher.blindIndex(rawKey, "  Alice@Example.COM ", "email");
        String i2 = SymmetricCipher.blindIndex(rawKey, "alice@example.com", "email");
        String i3 = SymmetricCipher.blindIndex(rawKey, "alice@example.com", "ip");
        check(i1.startsWith("PQBIDX:v1:") && i1.length() == 74, "PQBIDX format");
        check(SymmetricCipher.constantTimeEquals(i1.getBytes(StandardCharsets.UTF_8), i2.getBytes(StandardCharsets.UTF_8)), "PQBIDX match");
        check(!i1.equals(i3), "PQBIDX domain separation");
        System.out.println("[PASS] blind index");

        // 3. ML-KEM-768 & ML-KEM-1024
        for (String alg : new String[]{"ML-KEM-768", "ML-KEM-1024"}) {
            PqcKeyPair kp = MlKemCipher.generateKeyPair(alg);
            KemEncapsulation enc = MlKemCipher.encapsulate(kp.publicKeyPem());
            check(Arrays.equals(MlKemCipher.decapsulate(kp.privateKeyPem(), enc.ciphertext()), enc.sharedSecret()), alg + " ss");
            String sealed = MlKemCipher.seal(kp.publicKeyPem(), msg, aad);
            check(sealed.startsWith("PQKEM:v1:" + alg + ":"), alg + " prefix");
            check(Arrays.equals(MlKemCipher.open(kp.privateKeyPem(), sealed, aad), msg), alg + " open");
            checkThrows(() -> MlKemCipher.open(kp.privateKeyPem(), sealed, "bad".getBytes(StandardCharsets.UTF_8)), alg + " bad AAD");
        }
        System.out.println("[PASS] ML-KEM-768 & ML-KEM-1024");

        // 4. Hybrid P-384 + ML-KEM
        for (String alg : new String[]{"P384-ML-KEM-768", "P384-ML-KEM-1024"}) {
            HybridKeyPair kp = HybridKemCipher.generateKeyPair(alg);
            String sealed = HybridKemCipher.seal(kp.publicBundleJson(), msg, aad);
            check(sealed.startsWith("PQHYB:v1:" + alg + ":"), alg + " prefix");
            check(Arrays.equals(HybridKemCipher.open(kp.privateBundleJson(), sealed, aad), msg), alg + " open");
            checkThrows(() -> HybridKemCipher.open(kp.privateBundleJson(), sealed, "bad".getBytes(StandardCharsets.UTF_8)), alg + " bad AAD");
        }
        System.out.println("[PASS] Hybrid P384-ML-KEM-768 & P384-ML-KEM-1024");

        // 5. ML-DSA-65 & ML-DSA-87
        for (String alg : new String[]{"ML-DSA-65", "ML-DSA-87"}) {
            PqcKeyPair kp = MlDsaSigner.generateKeyPair(alg);
            String sigTok = MlDsaSigner.signToken(kp.privateKeyPem(), msg);
            check(sigTok.startsWith("PQSIG:v1:" + alg + ":"), alg + " prefix");
            check(MlDsaSigner.verifyToken(kp.publicKeyPem(), msg, sigTok), alg + " verify");
            check(!MlDsaSigner.verifyToken(kp.publicKeyPem(), "tampered".getBytes(StandardCharsets.UTF_8), sigTok), alg + " tamper");
        }
        System.out.println("[PASS] ML-DSA-65 & ML-DSA-87");

        // 6. Facade signAndSeal / openAndVerify
        QuantumSafeCrypto qsc = new QuantumSafeCrypto();
        PqcKeyPair sender = qsc.generateSigningKeyPair();
        PqcKeyPair other = qsc.generateSigningKeyPair();
        HybridKeyPair rcpt = qsc.generateHybridKeyPair();
        String env = QuantumSafeCrypto.signAndSeal(sender.privateKeyPem(), rcpt.publicBundleJson(), msg, aad);
        check(Arrays.equals(QuantumSafeCrypto.openAndVerify(sender.publicKeyPem(), rcpt.privateBundleJson(), env, aad), msg), "PQENV open");
        checkThrows(() -> QuantumSafeCrypto.openAndVerify(other.publicKeyPem(), rcpt.privateBundleJson(), env, aad), "PQENV wrong sender");
        System.out.println("[PASS] QuantumSafeCrypto facade signAndSeal / openAndVerify");

        System.out.println("ALL_JAVA_PQC_TESTS_PASSED");
    }
}
