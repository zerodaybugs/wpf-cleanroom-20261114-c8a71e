param(
    [Parameter(Mandatory = $true)]
    [string]$EvidenceDirectory,

    [Parameter(Mandatory = $true)]
    [string]$PrivateRoot,

    [Parameter(Mandatory = $true)]
    [string]$PrivateZip,

    [Parameter(Mandatory = $true)]
    [string]$DecryptReceipt,

    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,

    [Parameter(Mandatory = $true)]
    [string]$TargetLabel,

    [Parameter(Mandatory = $true)]
    [string]$TargetFramework,

    [Parameter(Mandatory = $true)]
    [string]$SdkVersion,

    [Parameter(Mandatory = $true)]
    [string]$RuntimeVersion,

    [Parameter(Mandatory = $true)]
    [int]$Repeat
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Hmac-Sha256([byte[]]$Key, [byte[]]$Data) {
    $hmac = [Security.Cryptography.HMACSHA256]::new($Key)
    try {
        return $hmac.ComputeHash($Data)
    }
    finally {
        $hmac.Dispose()
    }
}

function Join-Bytes([byte[][]]$Arrays) {
    $length = 0
    foreach ($array in $Arrays) {
        $length += $array.Length
    }

    $result = [byte[]]::new($length)
    $offset = 0
    foreach ($array in $Arrays) {
        [Buffer]::BlockCopy($array, 0, $result, $offset, $array.Length)
        $offset += $array.Length
    }

    return $result
}

$EvidenceDirectory = [IO.Path]::GetFullPath($EvidenceDirectory)
$PrivateRoot = [IO.Path]::GetFullPath($PrivateRoot)
$PrivateZip = [IO.Path]::GetFullPath($PrivateZip)
$DecryptReceipt = [IO.Path]::GetFullPath($DecryptReceipt)
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)

foreach ($required in @($EvidenceDirectory, $PrivateRoot, $PrivateZip, $DecryptReceipt)) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "Required evidence input is missing: $required"
    }
}

$workspace = Join-Path ([IO.Path]::GetTempPath()) ("wpf-audio-boundary-package-{0}" -f [Guid]::NewGuid().ToString('N'))
$stage = Join-Path $workspace 'stage'
$plainZip = Join-Path $workspace 'evidence.zip'
New-Item -ItemType Directory -Force -Path $stage | Out-Null

try {
    Copy-Item -LiteralPath (Join-Path $EvidenceDirectory '*') -Destination $stage -Recurse -Force
    Copy-Item -LiteralPath (Join-Path $PrivateRoot 'wpf_audio_boundary_v1') -Destination (Join-Path $stage 'private-payload-source') -Recurse -Force
    Copy-Item -LiteralPath $DecryptReceipt -Destination (Join-Path $stage 'decrypt-receipt.txt') -Force

    @(
        "TARGET=$TargetLabel"
        "TFM=$TargetFramework"
        "SDK=$SdkVersion"
        "RUNTIME=$RuntimeVersion"
        "REPEAT=$Repeat"
        "GITHUB_RUN_ID=$env:GITHUB_RUN_ID"
        "GITHUB_RUN_ATTEMPT=$env:GITHUB_RUN_ATTEMPT"
        "GITHUB_SHA=$env:GITHUB_SHA"
        "RUNNER_OS=$env:RUNNER_OS"
        "RUNNER_ARCH=$env:RUNNER_ARCH"
        "UTC=$([DateTime]::UtcNow.ToString('o'))"
    ) | Set-Content -Encoding utf8 (Join-Path $stage 'job-receipt.txt')

    $manifestPath = Join-Path $stage 'PACKAGE_SHA256SUMS.txt'
    Get-ChildItem -LiteralPath $stage -Recurse -File |
        Where-Object Name -ne 'PACKAGE_SHA256SUMS.txt' |
        Sort-Object FullName |
        ForEach-Object {
            $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            $relative = $_.FullName.Substring($stage.Length + 1).Replace('\', '/')
            "$hash  $relative"
        } | Set-Content -Encoding utf8 $manifestPath

    $manifestEntries = 0
    foreach ($line in Get-Content -LiteralPath $manifestPath) {
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }
        if ($line -notmatch '^([0-9a-f]{64})  (.+)$') {
            throw "Invalid package manifest line: $line"
        }

        $expected = $Matches[1]
        $relative = $Matches[2].Replace('/', [IO.Path]::DirectorySeparatorChar)
        $candidate = Join-Path $stage $relative
        if (-not (Test-Path -LiteralPath $candidate)) {
            throw "Manifest file is missing: $relative"
        }
        $actual = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "Manifest mismatch: $relative"
        }
        $manifestEntries++
    }

    if ($manifestEntries -lt 10) {
        throw "Evidence package unexpectedly contains only $manifestEntries manifest entries."
    }
    Write-Host "PACKAGE_MANIFEST_GATE=PASS entries=$manifestEntries"

    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $plainZip -CompressionLevel Optimal
    $plain = [IO.File]::ReadAllBytes($plainZip)
    $privatePayload = [IO.File]::ReadAllBytes($PrivateZip)

    $masterInput = Join-Bytes @(
        [Text.Encoding]::UTF8.GetBytes('ZDB-WPF-AUDIO-BOUNDARY-EVIDENCE-V1'),
        [byte[]]@(0),
        $privatePayload
    )
    $master = [Security.Cryptography.SHA256]::HashData($masterInput)
    $encryptionKey = Hmac-Sha256 $master ([Text.Encoding]::UTF8.GetBytes('enc'))
    $authenticationKey = Hmac-Sha256 $master ([Text.Encoding]::UTF8.GetBytes('mac'))
    $iv = [byte[]]::new(16)
    [Security.Cryptography.RandomNumberGenerator]::Fill($iv)

    $aes = [Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $encryptionKey
        $aes.IV = $iv
        $encryptor = $aes.CreateEncryptor()
        try {
            $cipher = $encryptor.TransformFinalBlock($plain, 0, $plain.Length)
        }
        finally {
            $encryptor.Dispose()
        }
    }
    finally {
        $aes.Dispose()
    }

    $aad = Join-Bytes @([Text.Encoding]::UTF8.GetBytes('ZDB-WPF-AUDIO-BOUNDARY-EVIDENCE-V1'), [byte[]]@(0))
    $tag = Hmac-Sha256 $authenticationKey (Join-Bytes @($aad, $iv, $cipher))

    if (Test-Path -LiteralPath $OutputDirectory) {
        Remove-Item -LiteralPath $OutputDirectory -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null

    $cipherPath = Join-Path $OutputDirectory 'evidence.enc'
    $ivPath = Join-Path $OutputDirectory 'evidence.iv.b64'
    $tagPath = Join-Path $OutputDirectory 'evidence.tag.b64'
    $plainHashPath = Join-Path $OutputDirectory 'evidence.plain.sha256'
    $cipherHashPath = Join-Path $OutputDirectory 'evidence.cipher.sha256'
    $metadataPath = Join-Path $OutputDirectory 'metadata.json'

    [IO.File]::WriteAllBytes($cipherPath, $cipher)
    [IO.File]::WriteAllText($ivPath, [Convert]::ToBase64String($iv) + "`n")
    [IO.File]::WriteAllText($tagPath, [Convert]::ToBase64String($tag) + "`n")

    $plainHash = ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($plain))).ToLowerInvariant()
    $cipherHash = ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cipher))).ToLowerInvariant()
    [IO.File]::WriteAllText($plainHashPath, $plainHash + "`n")
    [IO.File]::WriteAllText($cipherHashPath, $cipherHash + "`n")

    $metadata = [ordered]@{
        schema = 'wpf-audio-boundary-encrypted-evidence/v2'
        scheme = 'AES-256-CBC+HMAC-SHA256'
        key_derivation = 'SHA256(context || private-payload-zip), then HMAC labels'
        target = $TargetLabel
        target_framework = $TargetFramework
        sdk = $SdkVersion
        runtime = $RuntimeVersion
        repeat = $Repeat
        manifest_entries = $manifestEntries
        evidence_plain_bytes = $plain.Length
        evidence_cipher_bytes = $cipher.Length
        evidence_plain_sha256 = $plainHash
        evidence_cipher_sha256 = $cipherHash
        run_id = $env:GITHUB_RUN_ID
        run_attempt = $env:GITHUB_RUN_ATTEMPT
        commit = $env:GITHUB_SHA
    }
    [IO.File]::WriteAllText($metadataPath, ($metadata | ConvertTo-Json -Depth 6) + "`n")

    foreach ($required in @($cipherPath, $ivPath, $tagPath, $plainHashPath, $cipherHashPath, $metadataPath)) {
        if (-not (Test-Path -LiteralPath $required)) {
            throw "Encrypted artifact output is missing: $required"
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_OUTPUT)) {
        @(
            "artifact_directory=$OutputDirectory"
            "plain_sha256=$plainHash"
            "cipher_sha256=$cipherHash"
            "manifest_entries=$manifestEntries"
        ) | Out-File -Encoding utf8 -FilePath $env:GITHUB_OUTPUT -Append
    }

    Write-Host "BOUNDARY_EVIDENCE_ENCRYPTION=PASS manifestEntries=$manifestEntries plainSha256=$plainHash cipherSha256=$cipherHash"
}
finally {
    if (Test-Path -LiteralPath $workspace) {
        Remove-Item -LiteralPath $workspace -Recurse -Force
    }
}
