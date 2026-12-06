using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using QuantumSafe.Crypto;

if (args.Contains("--rpc"))
{
    return RunRpc();
}

static void Assert(bool cond, string msg)
{
    if (!cond) throw new InvalidOperationException($"[FAIL] {msg}");
}

static void AssertThrows(Action fn, string msg)
{
    try { fn(); }
    catch (QuantumSafeCryptoException) { return; }
    throw new InvalidOperationException($"[FAIL] Expected QuantumSafeCryptoException: {msg}");
}

// 1. Symmetric
var keyHex = SymmetricCipher.GenerateKeyHex();
var msg = Encoding.UTF8.GetBytes("Top-secret post-quantum payload 🚀");
var aad = "tenant=42;table=notes"u8.ToArray();
var tok = SymmetricCipher.Encrypt(keyHex, msg, aad);
Assert(tok.StartsWith("PQENC:v1:"), "PQENC prefix");
Assert(SymmetricCipher.Decrypt(keyHex, tok, aad).SequenceEqual(msg), "PQENC roundtrip");
AssertThrows(() => SymmetricCipher.Decrypt(keyHex, tok, "wrong"u8), "wrong AAD");
var rawTok = PqcEncoding.Base64UrlDecode(tok["PQENC:v1:".Length..]);
rawTok[^1] ^= 0x01;
var flipped = "PQENC:v1:" + PqcEncoding.Base64UrlEncode(rawTok);
AssertThrows(() => SymmetricCipher.Decrypt(keyHex, flipped, aad), "tampered token");
var emptyTok = SymmetricCipher.Encrypt(keyHex, ReadOnlySpan<byte>.Empty);
Assert(SymmetricCipher.Decrypt(keyHex, emptyTok).Length == 0, "empty plaintext");
Console.WriteLine("[PASS] symmetric AES-256-GCM");

// 2. Blind index
var rawKey = SymmetricCipher.GenerateKey();
var i1 = SymmetricCipher.BlindIndex(rawKey, "  Alice@Example.COM ", "email");
var i2 = SymmetricCipher.BlindIndex(rawKey, "alice@example.com", "email");
var i3 = SymmetricCipher.BlindIndex(rawKey, "alice@example.com", "ip");
Assert(i1.StartsWith("PQBIDX:v1:") && i1.Length == 74, "PQBIDX format");
Assert(SymmetricCipher.ConstantTimeEquals(i1, i2), "PQBIDX equality");
Assert(i1 != i3, "PQBIDX domain separation");
Console.WriteLine("[PASS] blind index");

// 3. ML-KEM-768 & ML-KEM-1024
foreach (var (alg, ctLen) in new[] { ("ML-KEM-768", 1088), ("ML-KEM-1024", 1568) })
{
    var kp = MlKemCipher.GenerateKeyPair(alg);
    var enc = MlKemCipher.Encapsulate(kp.PublicKeyPem);
    Assert(enc.Ciphertext.Length == ctLen && enc.SharedSecret.Length == 32, $"{alg} lengths");
    Assert(MlKemCipher.Decapsulate(kp.PrivateKeyPem, enc.Ciphertext).SequenceEqual(enc.SharedSecret), $"{alg} ss match");
    var sealedTok = MlKemCipher.Seal(kp.PublicKeyPem, "ML-KEM secret"u8, "hdr"u8);
    Assert(sealedTok.StartsWith($"PQKEM:v1:{alg}:"), $"{alg} prefix");
    Assert(Encoding.UTF8.GetString(MlKemCipher.Open(kp.PrivateKeyPem, sealedTok, "hdr"u8)) == "ML-KEM secret", $"{alg} open");
    AssertThrows(() => MlKemCipher.Open(kp.PrivateKeyPem, sealedTok, "bad"u8), $"{alg} bad AAD");
}
Console.WriteLine("[PASS] ML-KEM-768 & ML-KEM-1024");

// 4. Hybrid P384 + ML-KEM
foreach (var alg in new[] { "P384-ML-KEM-768", "P384-ML-KEM-1024" })
{
    var kp = HybridKemCipher.GenerateKeyPair(alg);
    var sealedTok = HybridKemCipher.Seal(kp.PublicBundleJson(), "hybrid data"u8, "ctx"u8);
    Assert(sealedTok.StartsWith($"PQHYB:v1:{alg}:"), $"{alg} prefix");
    Assert(Encoding.UTF8.GetString(HybridKemCipher.Open(kp.PrivateBundleJson(), sealedTok, "ctx"u8)) == "hybrid data", $"{alg} open");
    AssertThrows(() => HybridKemCipher.Open(kp.PrivateBundleJson(), sealedTok, "bad"u8), $"{alg} bad AAD");
}
Console.WriteLine("[PASS] Hybrid P384-ML-KEM-768 & P384-ML-KEM-1024");

// 5. ML-DSA-65 & ML-DSA-87
foreach (var (alg, sigLen) in new[] { ("ML-DSA-65", 3309), ("ML-DSA-87", 4627) })
{
    var kp = MlDsaSigner.GenerateKeyPair(alg);
    var sig = MlDsaSigner.Sign(kp.PrivateKeyPem, "signed doc"u8);
    Assert(sig.Length == sigLen, $"{alg} sig len");
    Assert(MlDsaSigner.Verify(kp.PublicKeyPem, "signed doc"u8, sig), $"{alg} verify");
    Assert(!MlDsaSigner.Verify(kp.PublicKeyPem, "tampered"u8, sig), $"{alg} tamper reject");
    var sigTok = MlDsaSigner.SignToken(kp.PrivateKeyPem, "token msg"u8);
    Assert(sigTok.StartsWith($"PQSIG:v1:{alg}:"), $"{alg} prefix");
    Assert(MlDsaSigner.VerifyToken(kp.PublicKeyPem, "token msg"u8, sigTok), $"{alg} token verify");
    Assert(!MlDsaSigner.VerifyToken(kp.PublicKeyPem, "other"u8, sigTok), $"{alg} token reject");
}
Console.WriteLine("[PASS] ML-DSA-65 & ML-DSA-87");

// 6. Facade sign-then-seal
var qsc = new QuantumSafeCrypto();
var sender = qsc.GenerateSigningKeyPair();
var other = qsc.GenerateSigningKeyPair();
var rcptKem = qsc.GenerateKemKeyPair();
var rcptHyb = qsc.GenerateHybridKeyPair();

var e1 = QuantumSafeCrypto.SignAndSeal(sender.PrivateKeyPem, rcptKem.PublicKeyPem, "PQKEM auth"u8, "a1"u8);
Assert(Encoding.UTF8.GetString(QuantumSafeCrypto.OpenAndVerify(sender.PublicKeyPem, rcptKem.PrivateKeyPem, e1, "a1"u8)) == "PQKEM auth", "PQKEM env");
var e2 = QuantumSafeCrypto.SignAndSeal(sender.PrivateKeyPem, rcptHyb.PublicBundleJson(), "Hybrid auth"u8, "a2"u8);
Assert(Encoding.UTF8.GetString(QuantumSafeCrypto.OpenAndVerify(sender.PublicKeyPem, rcptHyb.PrivateBundleJson(), e2, "a2"u8)) == "Hybrid auth", "Hybrid env");
AssertThrows(() => QuantumSafeCrypto.OpenAndVerify(other.PublicKeyPem, rcptHyb.PrivateBundleJson(), e2, "a2"u8), "wrong sender");
Console.WriteLine("[PASS] QuantumSafeCrypto facade signAndSeal / openAndVerify");

Console.WriteLine("ALL_CSHARP_PQC_TESTS_PASSED");
return 0;

static int RunRpc()
{
    try
    {
        var stdin = Console.In.ReadToEnd();
        using var doc = JsonDocument.Parse(stdin);
        var root = doc.RootElement;
        string GetStr(string name, string def = "") =>
            root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() ?? def : def;

        var op = GetStr("op");
        var aad = PqcEncoding.Base64UrlDecode(GetStr("aad_b64u"));
        var res = new Dictionary<string, object?> { ["ok"] = true };

        switch (op)
        {
            case "sym_encrypt":
                res["token"] = SymmetricCipher.Encrypt(GetStr("key"), PqcEncoding.Base64UrlDecode(GetStr("pt_b64u")), aad);
                break;
            case "sym_decrypt":
                res["pt_b64u"] = PqcEncoding.Base64UrlEncode(SymmetricCipher.Decrypt(GetStr("key"), GetStr("token"), aad));
                break;
            case "blind_index":
                res["index"] = SymmetricCipher.BlindIndex(GetStr("key"), GetStr("value"), GetStr("context", "default"));
                break;
            case "kem_keygen":
            {
                var kp = MlKemCipher.GenerateKeyPair(GetStr("algorithm", "ML-KEM-768"));
                res["algorithm"] = kp.Algorithm;
                res["public_key_pem"] = kp.PublicKeyPem;
                res["private_key_pem"] = kp.PrivateKeyPem;
                break;
            }
            case "kem_seal":
                res["token"] = MlKemCipher.Seal(GetStr("public_key_pem"), PqcEncoding.Base64UrlDecode(GetStr("pt_b64u")), aad);
                break;
            case "kem_open":
                res["pt_b64u"] = PqcEncoding.Base64UrlEncode(MlKemCipher.Open(GetStr("private_key_pem"), GetStr("token"), aad));
                break;
            case "hyb_keygen":
            {
                var kp = HybridKemCipher.GenerateKeyPair(GetStr("algorithm", "P384-ML-KEM-768"));
                res["public_bundle"] = kp.PublicBundleJson();
                res["private_bundle"] = kp.PrivateBundleJson();
                break;
            }
            case "hyb_seal":
                res["token"] = HybridKemCipher.Seal(GetStr("public_bundle"), PqcEncoding.Base64UrlDecode(GetStr("pt_b64u")), aad);
                break;
            case "hyb_open":
                res["pt_b64u"] = PqcEncoding.Base64UrlEncode(HybridKemCipher.Open(GetStr("private_bundle"), GetStr("token"), aad));
                break;
            case "dsa_keygen":
            {
                var kp = MlDsaSigner.GenerateKeyPair(GetStr("algorithm", "ML-DSA-65"));
                res["algorithm"] = kp.Algorithm;
                res["public_key_pem"] = kp.PublicKeyPem;
                res["private_key_pem"] = kp.PrivateKeyPem;
                break;
            }
            case "dsa_sign":
                res["token"] = MlDsaSigner.SignToken(GetStr("private_key_pem"), PqcEncoding.Base64UrlDecode(GetStr("msg_b64u")));
                break;
            case "dsa_verify":
                res["valid"] = MlDsaSigner.VerifyToken(GetStr("public_key_pem"), PqcEncoding.Base64UrlDecode(GetStr("msg_b64u")), GetStr("token"));
                break;
            case "sign_and_seal":
                res["token"] = QuantumSafeCrypto.SignAndSeal(GetStr("sender_private_pem"), GetStr("recipient_public"), PqcEncoding.Base64UrlDecode(GetStr("pt_b64u")), aad);
                break;
            case "open_and_verify":
                res["pt_b64u"] = PqcEncoding.Base64UrlEncode(QuantumSafeCrypto.OpenAndVerify(GetStr("sender_public_pem"), GetStr("recipient_private"), GetStr("token"), aad));
                break;
            default:
                throw new QuantumSafeCryptoException($"Unknown op: {op}");
        }

        Console.Out.Write(JsonSerializer.Serialize(res));
        return 0;
    }
    catch (Exception ex)
    {
        Console.Out.Write(JsonSerializer.Serialize(new { ok = false, error = ex.Message }));
        return 1;
    }
}
