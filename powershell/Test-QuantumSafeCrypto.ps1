using module .\QuantumSafeCrypto.psm1

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "[FAIL] $Message" }
}

function Assert-Throws([scriptblock]$Block, [string]$Message) {
    $caught = $false
    try {
        & $Block | Out-Null
    } catch {
        $caught = $true
    }
    if (-not $caught) { throw "[FAIL] Expected exception: $Message" }
}

Write-Host ('PowerShell PQC backend mode: ' + [QuantumSafeCrypto]::BackendMode())

# 1. Symmetric AES-256-GCM + native blind index
$keyHex = [SymmetricCipher]::GenerateKeyHex()
$msg = 'Top-secret post-quantum payload'
$aad = 'tenant=42;table=notes'
$tok = [SymmetricCipher]::Encrypt($keyHex, $msg, $aad)
Assert-True ($tok.StartsWith('PQENC:v1:')) 'PQENC prefix'
$dec = [System.Text.Encoding]::UTF8.GetString([SymmetricCipher]::Decrypt($keyHex, $tok, $aad))
Assert-True ($dec -eq $msg) 'PQENC roundtrip'
Assert-Throws { [SymmetricCipher]::Decrypt($keyHex, $tok, 'wrong-aad') } 'wrong AAD'
Write-Host '[PASS] symmetric AES-256-GCM'

$i1 = [SymmetricCipher]::BlindIndex($keyHex, '  Alice@Example.COM ', 'email')
$i2 = [SymmetricCipher]::BlindIndex($keyHex, 'alice@example.com', 'email')
$i3 = [SymmetricCipher]::BlindIndex($keyHex, 'alice@example.com', 'ip')
Assert-True ($i1.StartsWith('PQBIDX:v1:') -and $i1.Length -eq 74) 'PQBIDX format'
Assert-True ([SymmetricCipher]::ConstantTimeEquals($i1, $i2)) 'PQBIDX match'
Assert-True ($i1 -ne $i3) 'PQBIDX domain separation'
Write-Host '[PASS] native HKDF-SHA-384 + HMAC-SHA-384 blind index'

# 2. ML-KEM-768 & ML-KEM-1024
foreach ($alg in @('ML-KEM-768', 'ML-KEM-1024')) {
    $kp = [MlKemCipher]::GenerateKeyPair($alg)
    $sealed = [MlKemCipher]::Seal($kp.PublicKeyPem, 'ML-KEM secret', 'hdr')
    Assert-True ($sealed.StartsWith("PQKEM:v1:${alg}:")) "$alg prefix"
    $opened = [System.Text.Encoding]::UTF8.GetString([MlKemCipher]::Open($kp.PrivateKeyPem, $sealed, 'hdr'))
    Assert-True ($opened -eq 'ML-KEM secret') "$alg open"
    Assert-Throws { [MlKemCipher]::Open($kp.PrivateKeyPem, $sealed, 'bad') } "$alg bad AAD"
}
Write-Host '[PASS] ML-KEM-768 & ML-KEM-1024'

# 3. Hybrid P-384 + ML-KEM
foreach ($alg in @('P384-ML-KEM-768', 'P384-ML-KEM-1024')) {
    $kp = [HybridKemCipher]::GenerateKeyPair($alg)
    $sealed = [HybridKemCipher]::Seal($kp.PublicBundleJson, 'hybrid data', 'ctx')
    Assert-True ($sealed.StartsWith("PQHYB:v1:${alg}:")) "$alg prefix"
    $opened = [System.Text.Encoding]::UTF8.GetString([HybridKemCipher]::Open($kp.PrivateBundleJson, $sealed, 'ctx'))
    Assert-True ($opened -eq 'hybrid data') "$alg open"
}
Write-Host '[PASS] Hybrid P384-ML-KEM-768 & P384-ML-KEM-1024'

# 4. ML-DSA-65 & ML-DSA-87
foreach ($alg in @('ML-DSA-65', 'ML-DSA-87')) {
    $kp = [MlDsaSigner]::GenerateKeyPair($alg)
    $sig = [MlDsaSigner]::SignToken($kp.PrivateKeyPem, 'signed doc')
    Assert-True ($sig.StartsWith("PQSIG:v1:${alg}:")) "$alg prefix"
    Assert-True ([MlDsaSigner]::VerifyToken($kp.PublicKeyPem, 'signed doc', $sig)) "$alg verify"
    Assert-True (-not [MlDsaSigner]::VerifyToken($kp.PublicKeyPem, 'tampered', $sig)) "$alg reject"
}
Write-Host '[PASS] ML-DSA-65 & ML-DSA-87'

# 5. Facade sign-then-seal & cmdlet wrappers
$qsc = [QuantumSafeCrypto]::new()
$sender = $qsc.GenerateSigningKeyPair()
$other = $qsc.GenerateSigningKeyPair()
$rcpt = $qsc.GenerateHybridKeyPair()
$envTok = [QuantumSafeCrypto]::SignAndSeal($sender.PrivateKeyPem, $rcpt.PublicBundleJson, 'authenticated msg', 'm1')
$openedEnv = [System.Text.Encoding]::UTF8.GetString([QuantumSafeCrypto]::OpenAndVerify($sender.PublicKeyPem, $rcpt.PrivateBundleJson, $envTok, 'm1'))
Assert-True ($openedEnv -eq 'authenticated msg') 'PQENV roundtrip'
Assert-Throws { [QuantumSafeCrypto]::OpenAndVerify($other.PublicKeyPem, $rcpt.PrivateBundleJson, $envTok, 'm1') } 'PQENV wrong sender'

$wTok = Protect-PqcData -KeyOrPublicBundle $keyHex -Plaintext 'cmdlet test' -AssociatedData 'a'
$wOut = [System.Text.Encoding]::UTF8.GetString((Unprotect-PqcData -KeyOrPrivateBundle $keyHex -Token $wTok -AssociatedData 'a'))
Assert-True ($wOut -eq 'cmdlet test') 'cmdlet wrapper roundtrip'
Write-Host '[PASS] QuantumSafeCrypto facade & cmdlet wrappers'

Write-Host 'ALL_POWERSHELL_PQC_TESTS_PASSED'
