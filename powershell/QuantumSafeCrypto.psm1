#Requires -Version 5.1
<#
.SYNOPSIS
    Quantum-Safe Cryptography PowerShell Module (SPEC v1).

.DESCRIPTION
    Provides compatible PowerShell 5.1 & 7+ classes implementing:
      - SymmetricCipher   : AES-256-GCM (PQENC:v1), HKDF-SHA-384, HMAC-SHA-384 blind index (PQBIDX:v1)
      - MlKemCipher       : NIST FIPS 203 ML-KEM-768 / ML-KEM-1024 (PQKEM:v1)
      - HybridKemCipher   : Defense-in-depth P-384 + ML-KEM-768/1024 (PQHYB:v1)
      - MlDsaSigner       : NIST FIPS 204 ML-DSA-65 / ML-DSA-87 (PQSIG:v1)
      - QuantumSafeCrypto : Unified facade including sign-then-seal envelopes (PQENV:v1)

    Backend priority:
      1. Native in-process .NET 10 System.Security.Cryptography.{MLKem,MLDsa,AesGcm}
         (loaded automatically on PowerShell 7.6+ / .NET 10 when QuantumSafeCrypto.dll
         is present or OS CNG/OpenSSL 3.5+ supports ML-KEM/ML-DSA).
      2. Stdin/stdout JSON RPC bridge to sibling compiled .NET 10 runner, Node.js >=24.7,
         Python (cryptography >=50), or PHP 8.2+ FFI (zero secrets on command line).

.NOTES
    To import classes into caller scope:
        using module .\QuantumSafeCrypto.psm1
#>

Set-StrictMode -Version Latest

class QuantumSafeCryptoException : System.Exception {
    QuantumSafeCryptoException([string]$message) : base($message) {}
}

class PqcKeyPair {
    [string]$Algorithm
    [string]$PublicKeyPem
    [string]$PrivateKeyPem

    PqcKeyPair([string]$algorithm, [string]$publicKeyPem, [string]$privateKeyPem) {
        $this.Algorithm = $algorithm
        $this.PublicKeyPem = $publicKeyPem
        $this.PrivateKeyPem = $privateKeyPem
    }
}

class HybridKeyPair {
    [string]$Algorithm
    [string]$PublicBundleJson
    [string]$PrivateBundleJson

    HybridKeyPair([string]$algorithm, [string]$publicBundleJson, [string]$privateBundleJson) {
        $this.Algorithm = $algorithm
        $this.PublicBundleJson = $publicBundleJson
        $this.PrivateBundleJson = $privateBundleJson
    }
}

class PqcEncoding {
    static [string] Base64UrlEncode([byte[]]$data) {
        if ($null -eq $data -or $data.Length -eq 0) { return '' }
        return [Convert]::ToBase64String($data).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    }

    static [byte[]] Base64UrlDecode([string]$text) {
        if ([string]::IsNullOrWhiteSpace($text)) { return [byte[]]@() }
        $s = $text.Trim()
        if ($s -notmatch '^[A-Za-z0-9_-]+=*$') {
            throw [QuantumSafeCryptoException]::new('Invalid base64url characters.')
        }
        $std = $s.TrimEnd('=').Replace('-', '+').Replace('_', '/')
        $pad = (4 - ($std.Length % 4)) % 4
        return [Convert]::FromBase64String($std + ('=' * $pad))
    }

    static [byte[]] ToUtf8Bytes([object]$value) {
        if ($null -eq $value) { return [byte[]]@() }
        if ($value -is [byte[]]) { return [byte[]]$value }
        return [System.Text.Encoding]::UTF8.GetBytes([string]$value)
    }

    static [void] Zeroize([byte[]]$buffer) {
        if ($null -ne $buffer -and $buffer.Length -gt 0) {
            [Array]::Clear($buffer, 0, $buffer.Length)
        }
    }
}

class PqcRuntimeBridge {
    static [string]$ModuleRoot = ''
    static [bool]$NativeChecked = $false
    static [bool]$NativeLoaded = $false
    static [string]$CachedBackendName = ''
    static [hashtable]$CachedRpcCommand = $null

    static [bool] TryLoadNativeDotNet() {
        if ([PqcRuntimeBridge]::NativeChecked) {
            return [PqcRuntimeBridge]::NativeLoaded
        }
        [PqcRuntimeBridge]::NativeChecked = $true

        # Check if running on .NET 10+ with native MLKem & MLDsa support
        if ([System.Environment]::Version.Major -ge 10) {
            $repoRoot = Split-Path -Parent ([PqcRuntimeBridge]::ModuleRoot)
            $dllCandidates = @(
                (Join-Path $repoRoot 'csharp\bin\Release\net10.0\QuantumSafeCrypto.dll'),
                (Join-Path $repoRoot 'csharp\bin\Debug\net10.0\QuantumSafeCrypto.dll')
            )
            foreach ($dll in $dllCandidates) {
                if (Test-Path -LiteralPath $dll) {
                    try {
                        Add-Type -Path $dll -ErrorAction Stop
                        $mlkemType = [type]::GetType('System.Security.Cryptography.MLKem, System.Security.Cryptography')
                        if ($null -ne $mlkemType -and $mlkemType::IsSupported) {
                            [PqcRuntimeBridge]::NativeLoaded = $true
                            [PqcRuntimeBridge]::CachedBackendName = 'dotnet10-native-inproc'
                            return $true
                        }
                    } catch {
                        # Fall back to RPC bridge
                    }
                }
            }
        }
        return $false
    }

    static [hashtable] ResolveRpcCommand() {
        if ($null -ne [PqcRuntimeBridge]::CachedRpcCommand) {
            return [PqcRuntimeBridge]::CachedRpcCommand
        }
        $repoRoot = Split-Path -Parent ([PqcRuntimeBridge]::ModuleRoot)
        $candidates = New-Object System.Collections.ArrayList

        # 1. Prebuilt .NET 10 test/RPC binary if available
        foreach ($cfg in @('Release', 'Debug')) {
            $csDll = Join-Path $repoRoot ("csharp\Tests\bin\{0}\net10.0\QuantumSafeCrypto.Tests.dll" -f $cfg)
            $dotnetCmd = Get-Command 'dotnet' -ErrorAction SilentlyContinue
            if ((Test-Path -LiteralPath $csDll) -and $null -ne $dotnetCmd) {
                [void]$candidates.Add(@{
                    Name = 'dotnet10-rpc'
                    File = $dotnetCmd.Source
                    Args = ('"{0}" --rpc' -f $csDll)
                })
            }
        }

        # 2. Node.js >= 24.7 zero-dependency ESM module
        $nodeScript = Join-Path $repoRoot 'nodejs\quantum_safe_crypto.mjs'
        $nodeCmd = Get-Command 'node' -ErrorAction SilentlyContinue
        if ((Test-Path -LiteralPath $nodeScript) -and $null -ne $nodeCmd) {
            [void]$candidates.Add(@{
                Name = 'nodejs-native-rpc'
                File = $nodeCmd.Source
                Args = ('"{0}" --rpc' -f $nodeScript)
            })
        }

        # 3. PHP 8.2+ native OpenSSL 3.5+ FFI
        $phpScript = Join-Path $repoRoot 'php\QuantumSafeCrypto.php'
        $phpCmd = Get-Command 'php' -ErrorAction SilentlyContinue
        if ((Test-Path -LiteralPath $phpScript) -and $null -ne $phpCmd) {
            [void]$candidates.Add(@{
                Name = 'php-ffi-rpc'
                File = $phpCmd.Source
                Args = ('-d extension=ffi -d ffi.enable=true "{0}" --rpc' -f $phpScript)
            })
        }

        # 4. Python with cryptography >= 50
        $pyScript = Join-Path $repoRoot 'python\quantum_safe_crypto.py'
        if (Test-Path -LiteralPath $pyScript) {
            if (-not [string]::IsNullOrWhiteSpace($env:PQC_PYTHON_BIN) -and (Test-Path -LiteralPath $env:PQC_PYTHON_BIN)) {
                [void]$candidates.Add(@{
                    Name = 'python-cryptography-rpc'
                    File = $env:PQC_PYTHON_BIN
                    Args = ('"{0}" --rpc' -f $pyScript)
                })
            }
            $pyCmd = Get-Command 'python' -ErrorAction SilentlyContinue
            if ($null -ne $pyCmd) {
                [void]$candidates.Add(@{
                    Name = 'python-cryptography-rpc'
                    File = $pyCmd.Source
                    Args = ('"{0}" --rpc' -f $pyScript)
                })
            }
        }

        # Pick first candidate that actually handles a symmetric key probe
        $probeJson = '{"op":"blind_index","key":"000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f","value":"probe","context":"test"}'
        foreach ($cand in $candidates) {
            try {
                $raw = [PqcRuntimeBridge]::InvokeProcess($cand.File, $cand.Args, $probeJson)
                $obj = $raw.StdOut | ConvertFrom-Json
                if ($raw.ExitCode -eq 0 -and $obj.ok -eq $true) {
                    [PqcRuntimeBridge]::CachedRpcCommand = $cand
                    [PqcRuntimeBridge]::CachedBackendName = $cand.Name
                    return $cand
                }
            } catch {
                continue
            }
        }

        throw [QuantumSafeCryptoException]::new(
            'No NIST PQC backend available. Use PowerShell 7.6+ (.NET 10), or ensure Node.js >=24.7, PHP 8.2+ (ext-ffi + OpenSSL 3.5+), or Python (cryptography >=50) is installed.'
        )
    }

    static [hashtable] InvokeProcess([string]$file, [string]$arguments, [string]$stdinText) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $file
        $psi.Arguments = $arguments
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $psi.StandardOutputEncoding = $utf8NoBom
        $psi.StandardErrorEncoding = $utf8NoBom

        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        [void]$proc.Start()
        try {
            $writer = New-Object System.IO.StreamWriter($proc.StandardInput.BaseStream, $utf8NoBom)
            $writer.Write($stdinText)
            $writer.Flush()
            $writer.Close()

            $stdout = $proc.StandardOutput.ReadToEnd()
            $stderr = $proc.StandardError.ReadToEnd()
            $proc.WaitForExit()
            return @{
                ExitCode = $proc.ExitCode
                StdOut   = $stdout
                StdErr   = $stderr
            }
        } finally {
            $proc.Dispose()
        }
    }

    static [object] CallRpc([hashtable]$payload) {
        $cmd = [PqcRuntimeBridge]::ResolveRpcCommand()
        $json = $payload | ConvertTo-Json -Compress -Depth 8
        $res = [PqcRuntimeBridge]::InvokeProcess($cmd.File, $cmd.Args, $json)
        if ([string]::IsNullOrWhiteSpace($res.StdOut)) {
            throw [QuantumSafeCryptoException]::new(("PQC backend '{0}' returned empty response: {1}" -f $cmd.Name, $res.StdErr))
        }
        $obj = $res.StdOut | ConvertFrom-Json
        if ($res.ExitCode -ne 0 -or $obj.ok -ne $true) {
            $errMsg = if ($null -ne $obj.error) { [string]$obj.error } else { $res.StdErr }
            throw [QuantumSafeCryptoException]::new($errMsg)
        }
        return $obj
    }

    static [type] GetNativeType([string]$shortName) {
        return [type]::GetType("QuantumSafe.Crypto.$shortName, QuantumSafeCrypto", $true)
    }

    static [string] BackendMode() {
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            return [PqcRuntimeBridge]::CachedBackendName
        }
        $cmd = [PqcRuntimeBridge]::ResolveRpcCommand()
        return [string]$cmd.Name
    }
}

[PqcRuntimeBridge]::ModuleRoot = $PSScriptRoot

class SymmetricCipher {
    static [byte[]] GenerateKey() {
        $buf = New-Object byte[] 32
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try {
            $rng.GetBytes($buf)
        } finally {
            $rng.Dispose()
        }
        return $buf
    }

    static [string] GenerateKeyHex() {
        $k = [SymmetricCipher]::GenerateKey()
        try {
            return ([System.BitConverter]::ToString($k)).Replace('-', '').ToLowerInvariant()
        } finally {
            [PqcEncoding]::Zeroize($k)
        }
    }

    static [byte[]] Sha384([object]$data) {
        $bytes = [PqcEncoding]::ToUtf8Bytes($data)
        $sha = [System.Security.Cryptography.SHA384]::Create()
        try {
            return $sha.ComputeHash($bytes)
        } finally {
            $sha.Dispose()
        }
    }

    <# Native RFC 5869 HKDF-SHA-384 works in both Windows PowerShell 5.1 and PowerShell 7+ #>
    static [byte[]] DeriveKey([byte[]]$ikm, [byte[]]$salt, [byte[]]$info, [int]$length) {
        if ($length -le 0 -or $length -gt (255 * 48)) {
            throw [QuantumSafeCryptoException]::new("Invalid HKDF-SHA-384 output length: $length")
        }
        [byte[]]$actualSalt = if ($null -eq $salt -or $salt.Length -eq 0) { New-Object byte[] 48 } else { [byte[]]$salt }
        [byte[]]$infoBytes = if ($null -eq $info) { [byte[]]@() } else { [byte[]]$info }

        $hmacExtract = New-Object System.Security.Cryptography.HMACSHA384(,$actualSalt)
        [byte[]]$prk = $null
        try {
            [byte[]]$prk = $hmacExtract.ComputeHash([byte[]]$ikm)
            $n = [int][Math]::Ceiling($length / 48.0)
            [byte[]]$okm = New-Object byte[] $length
            [byte[]]$t = [byte[]]@()
            $offset = 0
            for ($i = 1; $i -le $n; $i++) {
                $inputLen = $t.Length + $infoBytes.Length + 1
                $stepIn = New-Object byte[] $inputLen
                if ($t.Length -gt 0) { [Buffer]::BlockCopy($t, 0, $stepIn, 0, $t.Length) }
                if ($infoBytes.Length -gt 0) { [Buffer]::BlockCopy($infoBytes, 0, $stepIn, $t.Length, $infoBytes.Length) }
                $stepIn[$inputLen - 1] = [byte]$i
                $hmacExpand = New-Object System.Security.Cryptography.HMACSHA384(,$prk)
                try {
                    $t = $hmacExpand.ComputeHash($stepIn)
                } finally {
                    $hmacExpand.Dispose()
                    [PqcEncoding]::Zeroize($stepIn)
                }
                $copyLen = [Math]::Min($t.Length, $length - $offset)
                [Buffer]::BlockCopy($t, 0, $okm, $offset, $copyLen)
                $offset += $copyLen
            }
            [PqcEncoding]::Zeroize($t)
            return $okm
        } finally {
            $hmacExtract.Dispose()
            [PqcEncoding]::Zeroize($prk)
        }
    }

    static [byte[]] NormalizeKey([object]$rawKey) {
        if ($rawKey -is [byte[]] -and ([byte[]]$rawKey).Length -eq 32) {
            $copy = New-Object byte[] 32
            [Buffer]::BlockCopy([byte[]]$rawKey, 0, $copy, 0, 32)
            return $copy
        }
        $trimmed = ([System.Text.Encoding]::UTF8.GetString([PqcEncoding]::ToUtf8Bytes($rawKey))).Trim()
        if ([string]::IsNullOrEmpty($trimmed)) {
            throw [QuantumSafeCryptoException]::new('Symmetric key cannot be empty.')
        }
        if ($trimmed -match '^[0-9a-fA-F]{64}$') {
            $out = New-Object byte[] 32
            for ($i = 0; $i -lt 32; $i++) {
                $out[$i] = [Convert]::ToByte($trimmed.Substring($i * 2, 2), 16)
            }
            return $out
        }
        if (($trimmed.Length -eq 43 -or $trimmed.Length -eq 44) -and $trimmed -match '^[A-Za-z0-9+/=_-]+$') {
            $std = $trimmed.Replace('-', '+').Replace('_', '/')
            $pad = (4 - ($std.Length % 4)) % 4
            try {
                $dec = [Convert]::FromBase64String($std + ('=' * $pad))
                if ($dec.Length -eq 32) { return $dec }
            } catch {}
        }
        $info = [System.Text.Encoding]::ASCII.GetBytes('PQC-SYM-KEY:v1')
        return [SymmetricCipher]::DeriveKey([System.Text.Encoding]::UTF8.GetBytes($trimmed), [byte[]]@(), $info, 32)
    }

    static [bool] ConstantTimeEquals([object]$a, [object]$b) {
        $ba = [PqcEncoding]::ToUtf8Bytes($a)
        $bb = [PqcEncoding]::ToUtf8Bytes($b)
        if ($ba.Length -ne $bb.Length) { return $false }
        [int]$diff = 0
        for ($i = 0; $i -lt $ba.Length; $i++) {
            $diff = $diff -bor ($ba[$i] -bxor $bb[$i])
        }
        return ($diff -eq 0)
    }

    static [string] BlindIndex([object]$key, [string]$value, [string]$context) {
        $ctx = if ([string]::IsNullOrEmpty($context)) { 'default' } else { $context }
        $master = [SymmetricCipher]::NormalizeKey($key)
        $info = [System.Text.Encoding]::UTF8.GetBytes("PQBIDX:v1:$ctx")
        $idxKey = [SymmetricCipher]::DeriveKey($master, [byte[]]@(), $info, 48)
        $hmac = New-Object System.Security.Cryptography.HMACSHA384(,$idxKey)
        try {
            $norm = [System.Text.Encoding]::UTF8.GetBytes($value.Trim().ToLowerInvariant())
            $digest = $hmac.ComputeHash($norm)
            $hex = ([System.BitConverter]::ToString($digest, 0, 32)).Replace('-', '').ToLowerInvariant()
            return "PQBIDX:v1:$hex"
        } finally {
            $hmac.Dispose()
            [PqcEncoding]::Zeroize($master)
            [PqcEncoding]::Zeroize($idxKey)
        }
    }

    static [string] KeyToHexString([object]$key) {
        $norm = [SymmetricCipher]::NormalizeKey($key)
        try {
            return ([System.BitConverter]::ToString($norm)).Replace('-', '').ToLowerInvariant()
        } finally {
            [PqcEncoding]::Zeroize($norm)
        }
    }

    static [string] Encrypt([object]$key, [object]$plaintext, [object]$aad) {
        $ptBytes = [PqcEncoding]::ToUtf8Bytes($plaintext)
        $aadBytes = [PqcEncoding]::ToUtf8Bytes($aad)
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            $k = [SymmetricCipher]::NormalizeKey($key)
            try {
                $t = [PqcRuntimeBridge]::GetNativeType('SymmetricCipher')
                return $t::Encrypt($k, $ptBytes, $aadBytes)
            } finally {
                [PqcEncoding]::Zeroize($k)
            }
        }
        $res = [PqcRuntimeBridge]::CallRpc(@{
            op       = 'sym_encrypt'
            key      = [SymmetricCipher]::KeyToHexString($key)
            pt_b64u  = [PqcEncoding]::Base64UrlEncode($ptBytes)
            aad_b64u = [PqcEncoding]::Base64UrlEncode($aadBytes)
        })
        return [string]$res.token
    }

    static [byte[]] Decrypt([object]$key, [string]$token, [object]$aad) {
        $aadBytes = [PqcEncoding]::ToUtf8Bytes($aad)
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            $k = [SymmetricCipher]::NormalizeKey($key)
            try {
                $t = [PqcRuntimeBridge]::GetNativeType('SymmetricCipher')
                return $t::Decrypt($k, $token, $aadBytes)
            } finally {
                [PqcEncoding]::Zeroize($k)
            }
        }
        $res = [PqcRuntimeBridge]::CallRpc(@{
            op       = 'sym_decrypt'
            key      = [SymmetricCipher]::KeyToHexString($key)
            token    = $token
            aad_b64u = [PqcEncoding]::Base64UrlEncode($aadBytes)
        })
        return [PqcEncoding]::Base64UrlDecode([string]$res.pt_b64u)
    }
}

class MlKemCipher {
    static [PqcKeyPair] GenerateKeyPair([string]$algorithm) {
        $alg = if ([string]::IsNullOrWhiteSpace($algorithm)) { 'ML-KEM-768' } else { $algorithm }
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            $t = [PqcRuntimeBridge]::GetNativeType('MlKemCipher')
            $kp = $t::GenerateKeyPair($alg)
            return [PqcKeyPair]::new($kp.Algorithm, $kp.PublicKeyPem, $kp.PrivateKeyPem)
        }
        $res = [PqcRuntimeBridge]::CallRpc(@{ op = 'kem_keygen'; algorithm = $alg })
        return [PqcKeyPair]::new([string]$res.algorithm, [string]$res.public_key_pem, [string]$res.private_key_pem)
    }

    static [string] Seal([string]$publicKeyPem, [object]$plaintext, [object]$aad) {
        $ptBytes = [PqcEncoding]::ToUtf8Bytes($plaintext)
        $aadBytes = [PqcEncoding]::ToUtf8Bytes($aad)
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            $t = [PqcRuntimeBridge]::GetNativeType('MlKemCipher')
            return $t::Seal($publicKeyPem, $ptBytes, $aadBytes)
        }
        $res = [PqcRuntimeBridge]::CallRpc(@{
            op             = 'kem_seal'
            public_key_pem = $publicKeyPem
            pt_b64u        = [PqcEncoding]::Base64UrlEncode($ptBytes)
            aad_b64u       = [PqcEncoding]::Base64UrlEncode($aadBytes)
        })
        return [string]$res.token
    }

    static [byte[]] Open([string]$privateKeyPem, [string]$token, [object]$aad) {
        $aadBytes = [PqcEncoding]::ToUtf8Bytes($aad)
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            $t = [PqcRuntimeBridge]::GetNativeType('MlKemCipher')
            return $t::Open($privateKeyPem, $token, $aadBytes)
        }
        $res = [PqcRuntimeBridge]::CallRpc(@{
            op              = 'kem_open'
            private_key_pem = $privateKeyPem
            token           = $token
            aad_b64u        = [PqcEncoding]::Base64UrlEncode($aadBytes)
        })
        return [PqcEncoding]::Base64UrlDecode([string]$res.pt_b64u)
    }
}

class HybridKemCipher {
    static [HybridKeyPair] GenerateKeyPair([string]$algorithm) {
        $alg = if ([string]::IsNullOrWhiteSpace($algorithm)) { 'P384-ML-KEM-768' } else { $algorithm }
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            $t = [PqcRuntimeBridge]::GetNativeType('HybridKemCipher')
            $kp = $t::GenerateKeyPair($alg)
            return [HybridKeyPair]::new($kp.Algorithm, $kp.PublicBundleJson(), $kp.PrivateBundleJson())
        }
        $res = [PqcRuntimeBridge]::CallRpc(@{ op = 'hyb_keygen'; algorithm = $alg })
        return [HybridKeyPair]::new($alg, [string]$res.public_bundle, [string]$res.private_bundle)
    }

    static [string] Seal([string]$publicBundleJson, [object]$plaintext, [object]$aad) {
        $ptBytes = [PqcEncoding]::ToUtf8Bytes($plaintext)
        $aadBytes = [PqcEncoding]::ToUtf8Bytes($aad)
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            $t = [PqcRuntimeBridge]::GetNativeType('HybridKemCipher')
            return $t::Seal($publicBundleJson, $ptBytes, $aadBytes)
        }
        $res = [PqcRuntimeBridge]::CallRpc(@{
            op            = 'hyb_seal'
            public_bundle = $publicBundleJson
            pt_b64u       = [PqcEncoding]::Base64UrlEncode($ptBytes)
            aad_b64u      = [PqcEncoding]::Base64UrlEncode($aadBytes)
        })
        return [string]$res.token
    }

    static [byte[]] Open([string]$privateBundleJson, [string]$token, [object]$aad) {
        $aadBytes = [PqcEncoding]::ToUtf8Bytes($aad)
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            $t = [PqcRuntimeBridge]::GetNativeType('HybridKemCipher')
            return $t::Open($privateBundleJson, $token, $aadBytes)
        }
        $res = [PqcRuntimeBridge]::CallRpc(@{
            op             = 'hyb_open'
            private_bundle = $privateBundleJson
            token          = $token
            aad_b64u       = [PqcEncoding]::Base64UrlEncode($aadBytes)
        })
        return [PqcEncoding]::Base64UrlDecode([string]$res.pt_b64u)
    }
}

class MlDsaSigner {
    static [PqcKeyPair] GenerateKeyPair([string]$algorithm) {
        $alg = if ([string]::IsNullOrWhiteSpace($algorithm)) { 'ML-DSA-65' } else { $algorithm }
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            $t = [PqcRuntimeBridge]::GetNativeType('MlDsaSigner')
            $kp = $t::GenerateKeyPair($alg)
            return [PqcKeyPair]::new($kp.Algorithm, $kp.PublicKeyPem, $kp.PrivateKeyPem)
        }
        $res = [PqcRuntimeBridge]::CallRpc(@{ op = 'dsa_keygen'; algorithm = $alg })
        return [PqcKeyPair]::new([string]$res.algorithm, [string]$res.public_key_pem, [string]$res.private_key_pem)
    }

    static [string] SignToken([string]$privateKeyPem, [object]$message) {
        $msgBytes = [PqcEncoding]::ToUtf8Bytes($message)
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            $t = [PqcRuntimeBridge]::GetNativeType('MlDsaSigner')
            return $t::SignToken($privateKeyPem, $msgBytes)
        }
        $res = [PqcRuntimeBridge]::CallRpc(@{
            op              = 'dsa_sign'
            private_key_pem = $privateKeyPem
            msg_b64u        = [PqcEncoding]::Base64UrlEncode($msgBytes)
        })
        return [string]$res.token
    }

    static [bool] VerifyToken([string]$publicKeyPem, [object]$message, [string]$token) {
        $msgBytes = [PqcEncoding]::ToUtf8Bytes($message)
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            $t = [PqcRuntimeBridge]::GetNativeType('MlDsaSigner')
            return $t::VerifyToken($publicKeyPem, $msgBytes, $token)
        }
        try {
            $res = [PqcRuntimeBridge]::CallRpc(@{
                op             = 'dsa_verify'
                public_key_pem = $publicKeyPem
                msg_b64u       = [PqcEncoding]::Base64UrlEncode($msgBytes)
                token          = $token
            })
            return [bool]$res.valid
        } catch {
            return $false
        }
    }
}

class QuantumSafeCrypto {
    [string]$KemAlgorithm = 'ML-KEM-768'
    [string]$HybridAlgorithm = 'P384-ML-KEM-768'
    [string]$SigAlgorithm = 'ML-DSA-65'

    QuantumSafeCrypto() {}

    QuantumSafeCrypto([string]$kemAlgorithm, [string]$hybridAlgorithm, [string]$sigAlgorithm) {
        $this.KemAlgorithm = $kemAlgorithm
        $this.HybridAlgorithm = $hybridAlgorithm
        $this.SigAlgorithm = $sigAlgorithm
    }

    static [type] GetNativeType([string]$shortName) {
        return [type]::GetType("QuantumSafe.Crypto.$shortName, QuantumSafeCrypto", $true)
    }

    static [string] BackendMode() {
        return [PqcRuntimeBridge]::BackendMode()
    }

    [string] GenerateSymmetricKeyHex() { return [SymmetricCipher]::GenerateKeyHex() }
    [string] Encrypt([object]$key, [object]$plaintext, [object]$aad) { return [SymmetricCipher]::Encrypt($key, $plaintext, $aad) }
    [byte[]] Decrypt([object]$key, [string]$token, [object]$aad) { return [SymmetricCipher]::Decrypt($key, $token, $aad) }
    [string] BlindIndex([object]$key, [string]$value, [string]$context) { return [SymmetricCipher]::BlindIndex($key, $value, $context) }
    [PqcKeyPair] GenerateKemKeyPair() { return [MlKemCipher]::GenerateKeyPair($this.KemAlgorithm) }
    [string] Seal([string]$publicKeyPem, [object]$plaintext, [object]$aad) { return [MlKemCipher]::Seal($publicKeyPem, $plaintext, $aad) }
    [byte[]] Open([string]$privateKeyPem, [string]$token, [object]$aad) { return [MlKemCipher]::Open($privateKeyPem, $token, $aad) }
    [HybridKeyPair] GenerateHybridKeyPair() { return [HybridKemCipher]::GenerateKeyPair($this.HybridAlgorithm) }
    [string] HybridSeal([string]$bundleJson, [object]$plaintext, [object]$aad) { return [HybridKemCipher]::Seal($bundleJson, $plaintext, $aad) }
    [byte[]] HybridOpen([string]$bundleJson, [string]$token, [object]$aad) { return [HybridKemCipher]::Open($bundleJson, $token, $aad) }
    [PqcKeyPair] GenerateSigningKeyPair() { return [MlDsaSigner]::GenerateKeyPair($this.SigAlgorithm) }
    [string] Sign([string]$privateKeyPem, [object]$message) { return [MlDsaSigner]::SignToken($privateKeyPem, $message) }
    [bool] Verify([string]$publicKeyPem, [object]$message, [string]$token) { return [MlDsaSigner]::VerifyToken($publicKeyPem, $message, $token) }

    static [string] SignAndSeal([string]$senderPrivatePem, [string]$recipientPublicOrBundle, [object]$plaintext, [object]$aad) {
        $ptBytes = [PqcEncoding]::ToUtf8Bytes($plaintext)
        $aadBytes = [PqcEncoding]::ToUtf8Bytes($aad)
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            $t = [PqcRuntimeBridge]::GetNativeType('QuantumSafeCrypto')
            return $t::SignAndSeal($senderPrivatePem, $recipientPublicOrBundle, $ptBytes, $aadBytes)
        }
        $res = [PqcRuntimeBridge]::CallRpc(@{
            op                 = 'sign_and_seal'
            sender_private_pem = $senderPrivatePem
            recipient_public   = $recipientPublicOrBundle
            pt_b64u            = [PqcEncoding]::Base64UrlEncode($ptBytes)
            aad_b64u           = [PqcEncoding]::Base64UrlEncode($aadBytes)
        })
        return [string]$res.token
    }

    static [byte[]] OpenAndVerify([string]$senderPublicPem, [string]$recipientPrivateOrBundle, [string]$token, [object]$aad) {
        $aadBytes = [PqcEncoding]::ToUtf8Bytes($aad)
        if ([PqcRuntimeBridge]::TryLoadNativeDotNet()) {
            $t = [PqcRuntimeBridge]::GetNativeType('QuantumSafeCrypto')
            return $t::OpenAndVerify($senderPublicPem, $recipientPrivateOrBundle, $token, $aadBytes)
        }
        $res = [PqcRuntimeBridge]::CallRpc(@{
            op                = 'open_and_verify'
            sender_public_pem = $senderPublicPem
            recipient_private = $recipientPrivateOrBundle
            token             = $token
            aad_b64u          = [PqcEncoding]::Base64UrlEncode($aadBytes)
        })
        return [PqcEncoding]::Base64UrlDecode([string]$res.pt_b64u)
    }
}

# Idiomatic PowerShell cmdlet wrappers (usable via plain Import-Module)
function New-PqcKeyPair {
    param(
        [ValidateSet('ML-KEM-768', 'ML-KEM-1024', 'P384-ML-KEM-768', 'P384-ML-KEM-1024', 'ML-DSA-65', 'ML-DSA-87')]
        [string]$Algorithm = 'ML-KEM-768'
    )
    if ($Algorithm -like 'ML-KEM-*') { return [MlKemCipher]::GenerateKeyPair($Algorithm) }
    if ($Algorithm -like 'P384-ML-KEM-*') { return [HybridKemCipher]::GenerateKeyPair($Algorithm) }
    return [MlDsaSigner]::GenerateKeyPair($Algorithm)
}

function Protect-PqcData {
    param(
        [Parameter(Mandatory)][string]$KeyOrPublicBundle,
        [Parameter(Mandatory)][object]$Plaintext,
        [object]$AssociatedData = ''
    )
    $t = $KeyOrPublicBundle.TrimStart()
    if ($t.StartsWith('{')) { return [HybridKemCipher]::Seal($KeyOrPublicBundle, $Plaintext, $AssociatedData) }
    if ($t.StartsWith('-----BEGIN PUBLIC KEY-----')) { return [MlKemCipher]::Seal($KeyOrPublicBundle, $Plaintext, $AssociatedData) }
    return [SymmetricCipher]::Encrypt($KeyOrPublicBundle, $Plaintext, $AssociatedData)
}

function Unprotect-PqcData {
    param(
        [Parameter(Mandatory)][string]$KeyOrPrivateBundle,
        [Parameter(Mandatory)][string]$Token,
        [object]$AssociatedData = ''
    )
    if ($Token.StartsWith('PQHYB:v1:')) { return [HybridKemCipher]::Open($KeyOrPrivateBundle, $Token, $AssociatedData) }
    if ($Token.StartsWith('PQKEM:v1:')) { return [MlKemCipher]::Open($KeyOrPrivateBundle, $Token, $AssociatedData) }
    return [SymmetricCipher]::Decrypt($KeyOrPrivateBundle, $Token, $AssociatedData)
}

function New-PqcSignature {
    param([Parameter(Mandatory)][string]$PrivateKeyPem, [Parameter(Mandatory)][object]$Message)
    return [MlDsaSigner]::SignToken($PrivateKeyPem, $Message)
}

function Test-PqcSignature {
    param([Parameter(Mandatory)][string]$PublicKeyPem, [Parameter(Mandatory)][object]$Message, [Parameter(Mandatory)][string]$Token)
    return [MlDsaSigner]::VerifyToken($PublicKeyPem, $Message, $Token)
}

function Get-PqcBlindIndex {
    param([Parameter(Mandatory)][object]$Key, [Parameter(Mandatory)][string]$Value, [string]$Context = 'default')
    return [SymmetricCipher]::BlindIndex($Key, $Value, $Context)
}

Export-ModuleMember -Function New-PqcKeyPair, Protect-PqcData, Unprotect-PqcData, New-PqcSignature, Test-PqcSignature, Get-PqcBlindIndex
