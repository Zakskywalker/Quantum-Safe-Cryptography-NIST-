using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace QuantumSafe.Crypto;

/// <summary>
/// Exception thrown on any quantum-safe cryptographic, parsing, or authentication error.
/// </summary>
public sealed class QuantumSafeCryptoException : Exception
{
    public QuantumSafeCryptoException(string message) : base(message) { }
    public QuantumSafeCryptoException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>
/// RFC 4648 URL-safe Base64 and PEM encoding utilities conforming to SPEC v1.
/// </summary>
public static class PqcEncoding
{
    private static readonly Regex ValidB64Url = new("^[A-Za-z0-9_-]+=*$", RegexOptions.Compiled);

    public static string Base64UrlEncode(ReadOnlySpan<byte> data)
    {
        return Convert.ToBase64String(data)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    public static byte[] Base64UrlDecode(string text)
    {
        if (text is null)
            throw new QuantumSafeCryptoException("Base64url input cannot be null.");

        var s = text.Trim();
        if (s.Length == 0)
            return Array.Empty<byte>();

        if (!ValidB64Url.IsMatch(s))
            throw new QuantumSafeCryptoException("Invalid base64url characters.");

        var std = s.TrimEnd('=').Replace('-', '+').Replace('_', '/');
        var pad = (4 - (std.Length % 4)) % 4;
        try
        {
            return Convert.FromBase64String(std + new string('=', pad));
        }
        catch (FormatException ex)
        {
            throw new QuantumSafeCryptoException("Invalid base64url payload.", ex);
        }
    }

    public static byte[] Concat(params ReadOnlyMemory<byte>[] segments)
    {
        int total = 0;
        foreach (var seg in segments)
            total += seg.Length;

        var result = new byte[total];
        int offset = 0;
        foreach (var seg in segments)
        {
            seg.Span.CopyTo(result.AsSpan(offset));
            offset += seg.Length;
        }
        return result;
    }

    public static byte[] PadLeft(byte[] data, int targetLength)
    {
        if (data.Length == targetLength)
            return data;
        if (data.Length > targetLength)
            throw new QuantumSafeCryptoException($"Byte array length {data.Length} exceeds target {targetLength}.");
        var outBuf = new byte[targetLength];
        Buffer.BlockCopy(data, 0, outBuf, targetLength - data.Length, data.Length);
        return outBuf;
    }
}

public sealed record PqcKeyPair(
    string Algorithm,
    string PublicKeyPem,
    string PrivateKeyPem
);

public sealed record KemEncapsulation(
    string Algorithm,
    byte[] Ciphertext,
    byte[] SharedSecret
);

public sealed record HybridKeyPair(
    string Algorithm,
    string MlKemAlgorithm,
    string EcCurve,
    string MlKemPublicPem,
    string MlKemPrivatePem,
    string EcPublicPem,
    string EcPrivatePem
)
{
    private sealed class BundleDto
    {
        [JsonPropertyName("version")] public int Version { get; set; } = 1;
        [JsonPropertyName("algorithm")] public string Algorithm { get; set; } = "";
        [JsonPropertyName("mlkem_algorithm")] public string MlKemAlgorithm { get; set; } = "";
        [JsonPropertyName("ec_curve")] public string EcCurve { get; set; } = "P-384";
        [JsonPropertyName("mlkem_public_pem")] public string MlKemPublicPem { get; set; } = "";
        [JsonPropertyName("mlkem_private_pem")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? MlKemPrivatePem { get; set; }
        [JsonPropertyName("ec_public_pem")] public string EcPublicPem { get; set; } = "";
        [JsonPropertyName("ec_private_pem")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? EcPrivatePem { get; set; }
    }

    public string PublicBundleJson() => JsonSerializer.Serialize(new BundleDto
    {
        Version = 1,
        Algorithm = Algorithm,
        MlKemAlgorithm = MlKemAlgorithm,
        EcCurve = EcCurve,
        MlKemPublicPem = MlKemPublicPem,
        EcPublicPem = EcPublicPem,
    });

    public string PrivateBundleJson() => JsonSerializer.Serialize(new BundleDto
    {
        Version = 1,
        Algorithm = Algorithm,
        MlKemAlgorithm = MlKemAlgorithm,
        EcCurve = EcCurve,
        MlKemPublicPem = MlKemPublicPem,
        MlKemPrivatePem = MlKemPrivatePem,
        EcPublicPem = EcPublicPem,
        EcPrivatePem = EcPrivatePem,
    });

    public static HybridKeyPair FromBundleJson(string json)
    {
        BundleDto? dto;
        try
        {
            dto = JsonSerializer.Deserialize<BundleDto>(json);
        }
        catch (Exception ex)
        {
            throw new QuantumSafeCryptoException("Invalid hybrid key bundle JSON.", ex);
        }

        if (dto is null || !HybridKemCipher.SupportedMap.TryGetValue(dto.Algorithm, out var mlkemAlg))
            throw new QuantumSafeCryptoException($"Unsupported hybrid algorithm: '{dto?.Algorithm}'.");

        return new HybridKeyPair(
            dto.Algorithm,
            mlkemAlg,
            "P-384",
            dto.MlKemPublicPem ?? "",
            dto.MlKemPrivatePem ?? "",
            dto.EcPublicPem ?? "",
            dto.EcPrivatePem ?? ""
        );
    }
}

/// <summary>
/// Quantum-safe symmetric primitives: AES-256-GCM (PQENC:v1), HKDF-SHA-384, and HMAC-SHA-384 blind indexes (PQBIDX:v1).
/// </summary>
public static class SymmetricCipher
{
    public const string PqEncPrefix = "PQENC:v1:";
    public const string PqBidxPrefix = "PQBIDX:v1:";
    public const int NonceLength = 12;
    public const int TagLength = 16;
    public const int KeyLength = 32;

    private static readonly Regex Hex64Regex = new("^[0-9a-fA-F]{64}$", RegexOptions.Compiled);
    private static readonly Regex B64CharsRegex = new("^[A-Za-z0-9+/=_-]+$", RegexOptions.Compiled);

    public static byte[] GenerateKey() => RandomNumberGenerator.GetBytes(KeyLength);

    public static string GenerateKeyHex() => Convert.ToHexStringLower(GenerateKey());

    public static byte[] DeriveKey(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info, int length = KeyLength)
    {
        if (length <= 0 || length > 255 * 48)
            throw new QuantumSafeCryptoException($"Invalid HKDF-SHA-384 output length: {length}.");
        return HKDF.DeriveKey(HashAlgorithmName.SHA384, ikm.ToArray(), length, salt.ToArray(), info.ToArray());
    }

    public static byte[] NormalizeKey(ReadOnlySpan<byte> rawKey)
    {
        if (rawKey.Length == KeyLength)
            return rawKey.ToArray();
        return NormalizeKey(Encoding.UTF8.GetString(rawKey));
    }

    public static byte[] NormalizeKey(string rawKey)
    {
        var trimmed = (rawKey ?? "").Trim();
        if (trimmed.Length == 0)
            throw new QuantumSafeCryptoException("Symmetric key cannot be empty.");

        if (Hex64Regex.IsMatch(trimmed))
            return Convert.FromHexString(trimmed);

        if ((trimmed.Length == 43 || trimmed.Length == 44) && B64CharsRegex.IsMatch(trimmed))
        {
            var std = trimmed.Replace('-', '+').Replace('_', '/');
            var pad = (4 - (std.Length % 4)) % 4;
            try
            {
                var dec = Convert.FromBase64String(std + new string('=', pad));
                if (dec.Length == KeyLength)
                    return dec;
            }
            catch (FormatException) { }
        }

        return DeriveKey(Encoding.UTF8.GetBytes(trimmed), ReadOnlySpan<byte>.Empty, "PQC-SYM-KEY:v1"u8, KeyLength);
    }

    public static byte[] Sha384(ReadOnlySpan<byte> data) => SHA384.HashData(data);

    public static byte[] Sha3_256(ReadOnlySpan<byte> data)
    {
        if (!SHA3_256.IsSupported)
            throw new QuantumSafeCryptoException("SHA3-256 is not supported by the current OS cryptographic provider.");
        return SHA3_256.HashData(data);
    }

    public static bool ConstantTimeEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b) =>
        CryptographicOperations.FixedTimeEquals(a, b);

    public static bool ConstantTimeEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    public static (byte[] Nonce, byte[] Tag, byte[] Ciphertext) EncryptRaw(
        byte[] key,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> aad = default)
    {
        var normKey = NormalizeKey(key);
        try
        {
            var nonce = RandomNumberGenerator.GetBytes(NonceLength);
            var tag = new byte[TagLength];
            var ciphertext = new byte[plaintext.Length];
            using var gcm = new AesGcm(normKey, TagLength);
            gcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);
            return (nonce, tag, ciphertext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(normKey);
        }
    }

    public static byte[] DecryptRaw(
        byte[] key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> aad = default)
    {
        if (nonce.Length != NonceLength || tag.Length != TagLength)
            throw new QuantumSafeCryptoException("Invalid AES-256-GCM nonce or authentication tag length.");

        var normKey = NormalizeKey(key);
        try
        {
            var plaintext = new byte[ciphertext.Length];
            using var gcm = new AesGcm(normKey, TagLength);
            gcm.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            return plaintext;
        }
        catch (AuthenticationTagMismatchException ex)
        {
            throw new QuantumSafeCryptoException("AES-256-GCM authentication tag verification failed.", ex);
        }
        catch (CryptographicException ex)
        {
            throw new QuantumSafeCryptoException("AES-256-GCM decryption failed.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(normKey);
        }
    }

    public static string Encrypt(string key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad = default) =>
        Encrypt(NormalizeKey(key), plaintext, aad);

    public static string Encrypt(byte[] key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad = default)
    {
        var (nonce, tag, ct) = EncryptRaw(key, plaintext, aad);
        var packed = PqcEncoding.Concat(nonce, tag, ct);
        return PqEncPrefix + PqcEncoding.Base64UrlEncode(packed);
    }

    public static byte[] Decrypt(string key, string token, ReadOnlySpan<byte> aad = default) =>
        Decrypt(NormalizeKey(key), token, aad);

    public static byte[] Decrypt(byte[] key, string token, ReadOnlySpan<byte> aad = default)
    {
        if (string.IsNullOrEmpty(token) || !token.StartsWith(PqEncPrefix, StringComparison.Ordinal))
            throw new QuantumSafeCryptoException("Token does not start with 'PQENC:v1:'.");

        var raw = PqcEncoding.Base64UrlDecode(token[PqEncPrefix.Length..]);
        if (raw.Length < NonceLength + TagLength)
            throw new QuantumSafeCryptoException("Truncated PQENC:v1 token.");

        return DecryptRaw(
            key,
            raw.AsSpan(0, NonceLength),
            raw.AsSpan(NonceLength, TagLength),
            raw.AsSpan(NonceLength + TagLength),
            aad);
    }

    public static string BlindIndex(string key, string value, string context = "default") =>
        BlindIndex(NormalizeKey(key), value, context);

    public static string BlindIndex(byte[] key, string value, string context = "default")
    {
        var master = NormalizeKey(key);
        var idxKey = DeriveKey(master, ReadOnlySpan<byte>.Empty, Encoding.UTF8.GetBytes($"PQBIDX:v1:{context}"), 48);
        try
        {
            var norm = Encoding.UTF8.GetBytes((value ?? "").Trim().ToLowerInvariant());
            var digest = HMACSHA384.HashData(idxKey, norm);
            return PqBidxPrefix + Convert.ToHexStringLower(digest.AsSpan(0, 32));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(master);
            CryptographicOperations.ZeroMemory(idxKey);
        }
    }
}

/// <summary>
/// NIST FIPS 203 ML-KEM key encapsulation and envelope encryption (PQKEM:v1) via native .NET 10 MLKem.
/// </summary>
public static class MlKemCipher
{
    private const int SaltLength = 32;

    private static void EnsureSupported()
    {
        if (!MLKem.IsSupported)
            throw new QuantumSafeCryptoException(
                "ML-KEM is not supported by the current OS cryptographic provider (requires Windows 11/Server 2025 PQC CNG or Linux OpenSSL 3.5+).");
    }

    private static MLKemAlgorithm ResolveAlgorithm(string name) => name switch
    {
        "ML-KEM-768" => MLKemAlgorithm.MLKem768,
        "ML-KEM-1024" => MLKemAlgorithm.MLKem1024,
        _ => throw new QuantumSafeCryptoException($"Unsupported ML-KEM algorithm: '{name}'."),
    };

    private static string AlgorithmName(MLKemAlgorithm alg)
    {
        if (alg == MLKemAlgorithm.MLKem768) return "ML-KEM-768";
        if (alg == MLKemAlgorithm.MLKem1024) return "ML-KEM-1024";
        throw new QuantumSafeCryptoException($"Unsupported ML-KEM algorithm: '{alg.Name}'.");
    }

    public static PqcKeyPair GenerateKeyPair(string algorithm = "ML-KEM-768")
    {
        EnsureSupported();
        var alg = ResolveAlgorithm(algorithm);
        using var key = MLKem.GenerateKey(alg);
        return new PqcKeyPair(
            algorithm,
            key.ExportSubjectPublicKeyInfoPem() + "\n",
            key.ExportPkcs8PrivateKeyPem() + "\n"
        );
    }

    public static KemEncapsulation Encapsulate(string publicKeyPem)
    {
        EnsureSupported();
        try
        {
            using var pub = MLKem.ImportFromPem(publicKeyPem);
            var algName = AlgorithmName(pub.Algorithm);
            var ct = new byte[pub.Algorithm.CiphertextSizeInBytes];
            var ss = new byte[pub.Algorithm.SharedSecretSizeInBytes];
            pub.Encapsulate(ct, ss);
            return new KemEncapsulation(algName, ct, ss);
        }
        catch (QuantumSafeCryptoException) { throw; }
        catch (Exception ex)
        {
            throw new QuantumSafeCryptoException("ML-KEM encapsulation failed.", ex);
        }
    }

    public static byte[] Decapsulate(string privateKeyPem, ReadOnlySpan<byte> ciphertext)
    {
        EnsureSupported();
        try
        {
            using var priv = MLKem.ImportFromPem(privateKeyPem);
            _ = AlgorithmName(priv.Algorithm);
            if (ciphertext.Length != priv.Algorithm.CiphertextSizeInBytes)
                throw new QuantumSafeCryptoException(
                    $"Invalid ciphertext length: got {ciphertext.Length}, expected {priv.Algorithm.CiphertextSizeInBytes}.");
            var ss = new byte[priv.Algorithm.SharedSecretSizeInBytes];
            priv.Decapsulate(ciphertext, ss);
            return ss;
        }
        catch (QuantumSafeCryptoException) { throw; }
        catch (Exception ex)
        {
            throw new QuantumSafeCryptoException("ML-KEM decapsulation failed.", ex);
        }
    }

    public static string Seal(string publicKeyPem, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad = default)
    {
        var encap = Encapsulate(publicKeyPem);
        byte[]? aesKey = null;
        try
        {
            var salt = RandomNumberGenerator.GetBytes(SaltLength);
            var info = Encoding.ASCII.GetBytes($"PQKEM:v1:{encap.Algorithm}");
            aesKey = SymmetricCipher.DeriveKey(encap.SharedSecret, salt, info, SymmetricCipher.KeyLength);
            var boundAad = PqcEncoding.Concat(
                Encoding.ASCII.GetBytes($"PQKEM:v1:{encap.Algorithm}:"),
                salt,
                encap.Ciphertext,
                SymmetricCipher.Sha384(aad));
            var (nonce, tag, ct) = SymmetricCipher.EncryptRaw(aesKey, plaintext, boundAad);
            return string.Join(':',
                "PQKEM",
                "v1",
                encap.Algorithm,
                PqcEncoding.Base64UrlEncode(salt),
                PqcEncoding.Base64UrlEncode(encap.Ciphertext),
                PqcEncoding.Base64UrlEncode(nonce),
                PqcEncoding.Base64UrlEncode(tag),
                PqcEncoding.Base64UrlEncode(ct));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encap.SharedSecret);
            if (aesKey is not null) CryptographicOperations.ZeroMemory(aesKey);
        }
    }

    public static byte[] Open(string privateKeyPem, string token, ReadOnlySpan<byte> aad = default)
    {
        EnsureSupported();
        var parts = (token ?? "").Split(':');
        if (parts.Length != 8 || parts[0] != "PQKEM" || parts[1] != "v1")
            throw new QuantumSafeCryptoException("Invalid PQKEM:v1 token format.");

        var algName = parts[2];
        var expectedAlg = ResolveAlgorithm(algName);
        var salt = PqcEncoding.Base64UrlDecode(parts[3]);
        var kemCt = PqcEncoding.Base64UrlDecode(parts[4]);
        var nonce = PqcEncoding.Base64UrlDecode(parts[5]);
        var tag = PqcEncoding.Base64UrlDecode(parts[6]);
        var ct = PqcEncoding.Base64UrlDecode(parts[7]);

        if (salt.Length != SaltLength || kemCt.Length != expectedAlg.CiphertextSizeInBytes)
            throw new QuantumSafeCryptoException("Invalid PQKEM:v1 salt or ciphertext length.");

        using var priv = MLKem.ImportFromPem(privateKeyPem);
        if (priv.Algorithm != expectedAlg)
            throw new QuantumSafeCryptoException($"Key algorithm mismatch: token={algName}, key={priv.Algorithm.Name}.");

        var ss = new byte[expectedAlg.SharedSecretSizeInBytes];
        byte[]? aesKey = null;
        try
        {
            priv.Decapsulate(kemCt, ss);
            var info = Encoding.ASCII.GetBytes($"PQKEM:v1:{algName}");
            aesKey = SymmetricCipher.DeriveKey(ss, salt, info, SymmetricCipher.KeyLength);
            var boundAad = PqcEncoding.Concat(
                Encoding.ASCII.GetBytes($"PQKEM:v1:{algName}:"),
                salt,
                kemCt,
                SymmetricCipher.Sha384(aad));
            return SymmetricCipher.DecryptRaw(aesKey, nonce, tag, ct, boundAad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ss);
            if (aesKey is not null) CryptographicOperations.ZeroMemory(aesKey);
        }
    }
}

/// <summary>
/// Defense-in-depth Hybrid P-384 + ML-KEM envelope encryption (PQHYB:v1).
/// </summary>
public static class HybridKemCipher
{
    public static readonly IReadOnlyDictionary<string, string> SupportedMap = new Dictionary<string, string>
    {
        ["P384-ML-KEM-768"] = "ML-KEM-768",
        ["P384-ML-KEM-1024"] = "ML-KEM-1024",
    };

    private static readonly byte[] P384SpkiHeader =
        Convert.FromHexString("3076301006072a8648ce3d020106052b81040022036200");
    private const int P384PointLength = 97;
    private const int P384SecretLength = 48;
    private const int SaltLength = 32;

    private static byte[] ExtractP384Point97(ECDiffieHellman ec)
    {
        var spki = ec.ExportSubjectPublicKeyInfo();
        if (spki.Length != P384SpkiHeader.Length + P384PointLength
            || !spki.AsSpan(0, P384SpkiHeader.Length).SequenceEqual(P384SpkiHeader)
            || spki[P384SpkiHeader.Length] != 0x04)
        {
            throw new QuantumSafeCryptoException("EC public key must be an uncompressed NIST P-384 key.");
        }
        return spki.AsSpan(P384SpkiHeader.Length).ToArray();
    }

    private static ECDiffieHellman ImportP384Point97(byte[] pt97)
    {
        if (pt97.Length != P384PointLength || pt97[0] != 0x04)
            throw new QuantumSafeCryptoException("Invalid uncompressed P-384 curve point.");
        var spki = PqcEncoding.Concat(P384SpkiHeader, pt97);
        var ec = ECDiffieHellman.Create();
        try
        {
            ec.ImportSubjectPublicKeyInfo(spki, out _);
            return ec;
        }
        catch (Exception ex)
        {
            ec.Dispose();
            throw new QuantumSafeCryptoException("Failed to import ephemeral P-384 public key.", ex);
        }
    }

    public static HybridKeyPair GenerateKeyPair(string algorithm = "P384-ML-KEM-768")
    {
        if (!SupportedMap.TryGetValue(algorithm, out var mlkemAlg))
            throw new QuantumSafeCryptoException($"Unsupported hybrid algorithm: '{algorithm}'.");

        var pq = MlKemCipher.GenerateKeyPair(mlkemAlg);
        using var ec = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        return new HybridKeyPair(
            algorithm,
            mlkemAlg,
            "P-384",
            pq.PublicKeyPem,
            pq.PrivateKeyPem,
            ec.ExportSubjectPublicKeyInfoPem() + "\n",
            ec.ExportPkcs8PrivateKeyPem() + "\n"
        );
    }

    public static string Seal(string recipientBundleJson, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad = default) =>
        Seal(HybridKeyPair.FromBundleJson(recipientBundleJson), plaintext, aad);

    public static string Seal(HybridKeyPair recipient, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad = default)
    {
        using var rcptEc = ECDiffieHellman.Create();
        rcptEc.ImportFromPem(recipient.EcPublicPem);
        var rcptPub97 = ExtractP384Point97(rcptEc);

        var encap = MlKemCipher.Encapsulate(recipient.MlKemPublicPem);
        if (encap.Algorithm != recipient.MlKemAlgorithm)
            throw new QuantumSafeCryptoException("Hybrid bundle ML-KEM key does not match declared algorithm.");

        using var ephEc = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        var ephPub97 = ExtractP384Point97(ephEc);
        var ecSs = PqcEncoding.PadLeft(ephEc.DeriveRawSecretAgreement(rcptEc.PublicKey), P384SecretLength);
        byte[]? ikm = null;
        byte[]? aesKey = null;
        try
        {
            var salt = RandomNumberGenerator.GetBytes(SaltLength);
            ikm = PqcEncoding.Concat(encap.SharedSecret, ecSs);
            var info = PqcEncoding.Concat(
                Encoding.ASCII.GetBytes($"PQHYB:v1:{recipient.Algorithm}:"),
                SymmetricCipher.Sha384(PqcEncoding.Concat(ephPub97, rcptPub97, encap.Ciphertext)));
            aesKey = SymmetricCipher.DeriveKey(ikm, salt, info, SymmetricCipher.KeyLength);
            var boundAad = PqcEncoding.Concat(
                Encoding.ASCII.GetBytes($"PQHYB:v1:{recipient.Algorithm}:"),
                salt,
                ephPub97,
                encap.Ciphertext,
                SymmetricCipher.Sha384(aad));
            var (nonce, tag, ct) = SymmetricCipher.EncryptRaw(aesKey, plaintext, boundAad);
            return string.Join(':',
                "PQHYB",
                "v1",
                recipient.Algorithm,
                PqcEncoding.Base64UrlEncode(salt),
                PqcEncoding.Base64UrlEncode(ephPub97),
                PqcEncoding.Base64UrlEncode(encap.Ciphertext),
                PqcEncoding.Base64UrlEncode(nonce),
                PqcEncoding.Base64UrlEncode(tag),
                PqcEncoding.Base64UrlEncode(ct));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encap.SharedSecret);
            CryptographicOperations.ZeroMemory(ecSs);
            if (ikm is not null) CryptographicOperations.ZeroMemory(ikm);
            if (aesKey is not null) CryptographicOperations.ZeroMemory(aesKey);
        }
    }

    public static byte[] Open(string recipientBundleJson, string token, ReadOnlySpan<byte> aad = default) =>
        Open(HybridKeyPair.FromBundleJson(recipientBundleJson), token, aad);

    public static byte[] Open(HybridKeyPair recipient, string token, ReadOnlySpan<byte> aad = default)
    {
        var parts = (token ?? "").Split(':');
        if (parts.Length != 9 || parts[0] != "PQHYB" || parts[1] != "v1")
            throw new QuantumSafeCryptoException("Invalid PQHYB:v1 token format.");

        var alg = parts[2];
        if (!SupportedMap.ContainsKey(alg))
            throw new QuantumSafeCryptoException($"Unsupported hybrid algorithm: '{alg}'.");
        if (recipient.Algorithm != alg)
            throw new QuantumSafeCryptoException($"Hybrid key algorithm mismatch: token={alg}, key={recipient.Algorithm}.");
        if (string.IsNullOrEmpty(recipient.MlKemPrivatePem) || string.IsNullOrEmpty(recipient.EcPrivatePem))
            throw new QuantumSafeCryptoException("Hybrid private bundle is missing private keys.");

        var salt = PqcEncoding.Base64UrlDecode(parts[3]);
        var ephPub97 = PqcEncoding.Base64UrlDecode(parts[4]);
        var kemCt = PqcEncoding.Base64UrlDecode(parts[5]);
        var nonce = PqcEncoding.Base64UrlDecode(parts[6]);
        var tag = PqcEncoding.Base64UrlDecode(parts[7]);
        var ct = PqcEncoding.Base64UrlDecode(parts[8]);
        if (salt.Length != SaltLength || ephPub97.Length != P384PointLength)
            throw new QuantumSafeCryptoException("Invalid PQHYB:v1 salt or ephemeral P-384 point length.");

        using var rcptEc = ECDiffieHellman.Create();
        rcptEc.ImportFromPem(recipient.EcPrivatePem);
        var rcptPub97 = ExtractP384Point97(rcptEc);
        using var ephEc = ImportP384Point97(ephPub97);

        var pqSs = MlKemCipher.Decapsulate(recipient.MlKemPrivatePem, kemCt);
        var ecSs = PqcEncoding.PadLeft(rcptEc.DeriveRawSecretAgreement(ephEc.PublicKey), P384SecretLength);
        byte[]? ikm = null;
        byte[]? aesKey = null;
        try
        {
            ikm = PqcEncoding.Concat(pqSs, ecSs);
            var info = PqcEncoding.Concat(
                Encoding.ASCII.GetBytes($"PQHYB:v1:{alg}:"),
                SymmetricCipher.Sha384(PqcEncoding.Concat(ephPub97, rcptPub97, kemCt)));
            aesKey = SymmetricCipher.DeriveKey(ikm, salt, info, SymmetricCipher.KeyLength);
            var boundAad = PqcEncoding.Concat(
                Encoding.ASCII.GetBytes($"PQHYB:v1:{alg}:"),
                salt,
                ephPub97,
                kemCt,
                SymmetricCipher.Sha384(aad));
            return SymmetricCipher.DecryptRaw(aesKey, nonce, tag, ct, boundAad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pqSs);
            CryptographicOperations.ZeroMemory(ecSs);
            if (ikm is not null) CryptographicOperations.ZeroMemory(ikm);
            if (aesKey is not null) CryptographicOperations.ZeroMemory(aesKey);
        }
    }
}

/// <summary>
/// NIST FIPS 204 ML-DSA digital signatures (PQSIG:v1) via native .NET 10 MLDsa.
/// </summary>
public static class MlDsaSigner
{
    private static void EnsureSupported()
    {
        if (!MLDsa.IsSupported)
            throw new QuantumSafeCryptoException(
                "ML-DSA is not supported by the current OS cryptographic provider (requires Windows 11/Server 2025 PQC CNG or Linux OpenSSL 3.5+).");
    }

    private static MLDsaAlgorithm ResolveAlgorithm(string name) => name switch
    {
        "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
        "ML-DSA-87" => MLDsaAlgorithm.MLDsa87,
        _ => throw new QuantumSafeCryptoException($"Unsupported ML-DSA algorithm: '{name}'."),
    };

    private static string AlgorithmName(MLDsaAlgorithm alg)
    {
        if (alg == MLDsaAlgorithm.MLDsa65) return "ML-DSA-65";
        if (alg == MLDsaAlgorithm.MLDsa87) return "ML-DSA-87";
        throw new QuantumSafeCryptoException($"Unsupported ML-DSA algorithm: '{alg.Name}'.");
    }

    public static PqcKeyPair GenerateKeyPair(string algorithm = "ML-DSA-65")
    {
        EnsureSupported();
        using var key = MLDsa.GenerateKey(ResolveAlgorithm(algorithm));
        return new PqcKeyPair(
            algorithm,
            key.ExportSubjectPublicKeyInfoPem() + "\n",
            key.ExportPkcs8PrivateKeyPem() + "\n"
        );
    }

    public static byte[] Sign(string privateKeyPem, ReadOnlySpan<byte> message)
    {
        EnsureSupported();
        using var priv = MLDsa.ImportFromPem(privateKeyPem);
        _ = AlgorithmName(priv.Algorithm);
        var sig = new byte[priv.Algorithm.SignatureSizeInBytes];
        priv.SignData(message, sig);
        return sig;
    }

    public static bool Verify(string publicKeyPem, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (!MLDsa.IsSupported) return false;
        try
        {
            using var pub = MLDsa.ImportFromPem(publicKeyPem);
            _ = AlgorithmName(pub.Algorithm);
            if (signature.Length != pub.Algorithm.SignatureSizeInBytes)
                return false;
            return pub.VerifyData(message, signature);
        }
        catch
        {
            return false;
        }
    }

    public static string SignToken(string privateKeyPem, ReadOnlySpan<byte> message)
    {
        EnsureSupported();
        using var priv = MLDsa.ImportFromPem(privateKeyPem);
        var algName = AlgorithmName(priv.Algorithm);
        var sig = new byte[priv.Algorithm.SignatureSizeInBytes];
        priv.SignData(message, sig);
        return $"PQSIG:v1:{algName}:{PqcEncoding.Base64UrlEncode(sig)}";
    }

    public static bool VerifyToken(string publicKeyPem, ReadOnlySpan<byte> message, string token)
    {
        if (!MLDsa.IsSupported || string.IsNullOrEmpty(token)) return false;
        try
        {
            var parts = token.Split(':');
            if (parts.Length != 4 || parts[0] != "PQSIG" || parts[1] != "v1")
                return false;
            using var pub = MLDsa.ImportFromPem(publicKeyPem);
            if (AlgorithmName(pub.Algorithm) != parts[2])
                return false;
            var sig = PqcEncoding.Base64UrlDecode(parts[3]);
            if (sig.Length != pub.Algorithm.SignatureSizeInBytes)
                return false;
            return pub.VerifyData(message, sig);
        }
        catch
        {
            return false;
        }
    }
}

/// <summary>
/// Unified high-level facade including sign-then-seal authenticated envelopes (PQENV:v1).
/// </summary>
public sealed class QuantumSafeCrypto
{
    public string KemAlgorithm { get; }
    public string HybridAlgorithm { get; }
    public string SigAlgorithm { get; }

    private sealed class EnvelopeDto
    {
        [JsonPropertyName("v")] public int Version { get; set; }
        [JsonPropertyName("pt")] public string Pt { get; set; } = "";
        [JsonPropertyName("sig")] public string Sig { get; set; } = "";
    }

    public QuantumSafeCrypto(
        string kemAlgorithm = "ML-KEM-768",
        string hybridAlgorithm = "P384-ML-KEM-768",
        string sigAlgorithm = "ML-DSA-65")
    {
        if (kemAlgorithm is not ("ML-KEM-768" or "ML-KEM-1024"))
            throw new QuantumSafeCryptoException($"Unsupported ML-KEM algorithm: '{kemAlgorithm}'.");
        if (!HybridKemCipher.SupportedMap.ContainsKey(hybridAlgorithm))
            throw new QuantumSafeCryptoException($"Unsupported hybrid algorithm: '{hybridAlgorithm}'.");
        if (sigAlgorithm is not ("ML-DSA-65" or "ML-DSA-87"))
            throw new QuantumSafeCryptoException($"Unsupported ML-DSA algorithm: '{sigAlgorithm}'.");

        KemAlgorithm = kemAlgorithm;
        HybridAlgorithm = hybridAlgorithm;
        SigAlgorithm = sigAlgorithm;
    }

    public byte[] GenerateSymmetricKey() => SymmetricCipher.GenerateKey();
    public string Encrypt(byte[] key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad = default) => SymmetricCipher.Encrypt(key, plaintext, aad);
    public byte[] Decrypt(byte[] key, string token, ReadOnlySpan<byte> aad = default) => SymmetricCipher.Decrypt(key, token, aad);
    public string BlindIndex(byte[] key, string value, string context = "default") => SymmetricCipher.BlindIndex(key, value, context);
    public PqcKeyPair GenerateKemKeyPair(string? algorithm = null) => MlKemCipher.GenerateKeyPair(algorithm ?? KemAlgorithm);
    public string Seal(string publicKeyPem, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad = default) => MlKemCipher.Seal(publicKeyPem, plaintext, aad);
    public byte[] Open(string privateKeyPem, string token, ReadOnlySpan<byte> aad = default) => MlKemCipher.Open(privateKeyPem, token, aad);
    public HybridKeyPair GenerateHybridKeyPair(string? algorithm = null) => HybridKemCipher.GenerateKeyPair(algorithm ?? HybridAlgorithm);
    public string HybridSeal(string bundleJson, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad = default) => HybridKemCipher.Seal(bundleJson, plaintext, aad);
    public byte[] HybridOpen(string bundleJson, string token, ReadOnlySpan<byte> aad = default) => HybridKemCipher.Open(bundleJson, token, aad);
    public PqcKeyPair GenerateSigningKeyPair(string? algorithm = null) => MlDsaSigner.GenerateKeyPair(algorithm ?? SigAlgorithm);
    public string Sign(string privateKeyPem, ReadOnlySpan<byte> message) => MlDsaSigner.SignToken(privateKeyPem, message);
    public bool Verify(string publicKeyPem, ReadOnlySpan<byte> message, string token) => MlDsaSigner.VerifyToken(publicKeyPem, message, token);

    private static byte[] EnvelopeTranscript(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad) =>
        PqcEncoding.Concat("PQENV:v1:"u8.ToArray(), SymmetricCipher.Sha384(aad), plaintext.ToArray());

    public static string SignAndSeal(
        string senderSignPrivateKeyPem,
        string recipientPublicKeyOrBundle,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> aad = default)
    {
        var sig = MlDsaSigner.SignToken(senderSignPrivateKeyPem, EnvelopeTranscript(plaintext, aad));
        var payload = JsonSerializer.SerializeToUtf8Bytes(new EnvelopeDto
        {
            Version = 1,
            Pt = PqcEncoding.Base64UrlEncode(plaintext),
            Sig = sig,
        });
        return recipientPublicKeyOrBundle.TrimStart().StartsWith('{')
            ? HybridKemCipher.Seal(recipientPublicKeyOrBundle, payload, aad)
            : MlKemCipher.Seal(recipientPublicKeyOrBundle, payload, aad);
    }

    public static byte[] OpenAndVerify(
        string senderSignPublicKeyPem,
        string recipientPrivateKeyOrBundle,
        string token,
        ReadOnlySpan<byte> aad = default)
    {
        byte[] raw;
        if (token.StartsWith("PQHYB:v1:", StringComparison.Ordinal))
            raw = HybridKemCipher.Open(recipientPrivateKeyOrBundle, token, aad);
        else if (token.StartsWith("PQKEM:v1:", StringComparison.Ordinal))
            raw = MlKemCipher.Open(recipientPrivateKeyOrBundle, token, aad);
        else
            throw new QuantumSafeCryptoException("Unsupported envelope token prefix.");

        EnvelopeDto? dto;
        try
        {
            dto = JsonSerializer.Deserialize<EnvelopeDto>(raw);
        }
        catch (Exception ex)
        {
            throw new QuantumSafeCryptoException("Malformed PQENV:v1 inner payload.", ex);
        }

        if (dto is null || dto.Version != 1 || string.IsNullOrEmpty(dto.Sig))
            throw new QuantumSafeCryptoException("Invalid PQENV:v1 payload schema.");

        var pt = PqcEncoding.Base64UrlDecode(dto.Pt);
        if (!MlDsaSigner.VerifyToken(senderSignPublicKeyPem, EnvelopeTranscript(pt, aad), dto.Sig))
            throw new QuantumSafeCryptoException("ML-DSA signature verification failed inside PQENV:v1 envelope.");

        return pt;
    }
}
