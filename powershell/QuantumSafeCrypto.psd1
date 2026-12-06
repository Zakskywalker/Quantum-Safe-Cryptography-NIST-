@{
    RootModule        = 'QuantumSafeCrypto.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = 'a49e8b32-6c7d-4e92-9f41-52b17f6e09c3'
    Author            = 'Zak Millikin'
    Description       = 'Cross-language NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), Hybrid P-384+ML-KEM, and AES-256-GCM cryptography module (SPEC v1).'
    PowerShellVersion = '5.1'
    FunctionsToExport = @(
        'New-PqcKeyPair',
        'Protect-PqcData',
        'Unprotect-PqcData',
        'New-PqcSignature',
        'Test-PqcSignature',
        'Get-PqcBlindIndex'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
