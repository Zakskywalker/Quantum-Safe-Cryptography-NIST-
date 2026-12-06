# Quantum-Safe Cryptography Multi-Language Library (`quantum_safe_crypto`)

A standalone, cross-language **Post-Quantum Cryptography (PQC)** class suite implementing
NIST-standardized quantum-resistant algorithms across **8 languages** using one shared,
normative wire format ([SPEC.md](SPEC.md)):

- **NIST FIPS 203 — ML-KEM** (`ML-KEM-768`, `ML-KEM-1024`) key encapsulation & envelope encryption (`PQKEM:v1`)
- **Hybrid KEM — P-384 + ML-KEM** (`P384-ML-KEM-768`, `P384-ML-KEM-1024`) defense-in-depth envelope encryption (`PQHYB:v1`, NIST SP 800-227 combiner)
- **NIST FIPS 204 — ML-DSA** (`ML-DSA-65`, `ML-DSA-87`) digital signatures (`PQSIG:v1`)
- **Authenticated Sign-Then-Seal** (`PQENV:v1`) combining `ML-DSA` + `ML-KEM` / Hybrid KEM
- **Quantum-Safe Symmetric Primitives** — `AES-256-GCM` (`PQENC:v1`), `HKDF-SHA-384`, and domain-separated `HMAC-SHA-384` blind indexes (`PQBIDX:v1`)

> **Important Security Design Principle**: None of these classes hand-roll lattice math or
> elliptic-curve arithmetic. Every language binds to audited, standard FIPS 203 / FIPS 204
> implementations (OpenSSL 3.5+/4.0, .NET 10 BCL, JDK 24+/25+ JEP 496/497, or RustCrypto).

## Language Matrix

| Language | Directory | Primary PQC Backend | External Dependencies |
|---|---|---|---|
| **Python** | [`python/`](python/) | `cryptography >= 50` (OpenSSL 3.5+/4.0 native `mlkem` & `mldsa`) | `cryptography` |
| **Node.js** | [`nodejs/`](nodejs/) | Built-in `node:crypto` (Node.js 24.7+ / 26+, OpenSSL 3.5+) | **None (0 npm packages)** |
| **PHP** | [`php/`](php/) | Native `FFI` -> OpenSSL 3.5+ `libcrypto` (auto CLI fallback if FFI disabled) | **None (built-in `openssl` + `ffi`)** |
| **C# (.NET 10)** | [`csharp/`](csharp/) | Built-in `System.Security.Cryptography.{MLKem,MLDsa}` (with OpenSSL 3.5+ P/Invoke fallback if Windows CNG lacks PQC) | **None (0 NuGet packages)** |
| **Rust** | [`rust/`](rust/) | RustCrypto `ml-kem`, `ml-dsa`, `p384`, `aes-gcm`, `hkdf`, `sha2`, `zeroize` | Standard `crates.io` crates |
| **Java (JDK 24+)** | [`java/`](java/) | Built-in JEP 496 (`ML-KEM`) & JEP 497 (`ML-DSA`) + `javax.crypto` | **None (0 Maven runtime deps)** |
| **PowerShell** | [`powershell/`](powershell/) | Native .NET 10 `MLKem`/`MLDsa` or OpenSSL 3.5+ P/Invoke / Node/Python bridge on PS 5.1 | None on .NET 10 / PS 7.6+ |
| **Bash** | [`bash/`](bash/) | OOP-style wrapper over OpenSSL 3.5+ / Node.js 24.7+ / Python `cryptography >= 50` | `node` or `python3` (for AEAD tag safety) |

## Unified Class Surface

Every language exposes the same conceptual classes:

1. **`SymmetricCipher`** — `generateKey`, `normalizeKey`, `deriveKey`, `encrypt`, `decrypt`, `blindIndex`, `sha384`, `constantTimeEquals`
2. **`MlKemCipher`** — `generateKeyPair`, `encapsulate`, `decapsulate`, `seal`, `open`
3. **`HybridKemCipher`** — `generateKeyPair`, `seal`, `open` (`P384-ML-KEM-768` / `P384-ML-KEM-1024`)
4. **`MlDsaSigner`** — `generateKeyPair`, `sign`, `verify`, `signToken`, `verifyToken`
5. **`QuantumSafeCrypto`** — unified facade adding `signAndSeal` and `openAndVerify`

## Quick Start & Tests

```bash
# Python (requires cryptography >= 50)
python python/test_quantum_safe_crypto.py

# Node.js (requires Node >= 24.7 / 26+)
node nodejs/test_quantum_safe_crypto.mjs

# PHP (native OpenSSL 3.5+ via FFI; works without FFI using automatic CLI fallback)
php -d extension=ffi -d ffi.enable=true php/test_quantum_safe_crypto.php

# C# (.NET 10)
dotnet run --project csharp/Tests/QuantumSafeCrypto.Tests.csproj

# Rust (requires Rust 1.85+)
cd rust && cargo test

# Java (requires JDK 24+ with JEP 496 & JEP 497)
cd java && mvn test

# PowerShell (5.1 or 7+)
powershell -ExecutionPolicy Bypass -File powershell/Test-QuantumSafeCrypto.ps1

# Bash (4+)
bash bash/test_quantum_safe_crypto.sh

# Cross-Language Interoperability Matrix
python tests/test_cross_language_interop.py
```

## Secret Handling Notes

- Private keys are exported in compact seed-only PKCS#8 PEM format (`86` bytes DER for ML-KEM, `54` bytes DER for ML-DSA). Treat them like root credentials — never commit private keys to source control.
- `AES-256-GCM` nonces (`12` bytes) and `HKDF` salts (`32` bytes) are freshly drawn from the OS CSPRNG on every operation.
- All comparisons of MAC tags / blind indexes / secrets use constant-time primitives.
- Mutable byte buffers holding shared secrets and derived AES keys are explicitly zeroized where the language runtime exposes writable memory (C#, Rust, Java, Node.js, PHP FFI, Python `bytearray`).
