param(
    [Parameter(Mandatory = $true)]
    [string]$RepositoryRoot,

    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory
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

function Read-Base64([string]$Path) {
    return [Convert]::FromBase64String((Get-Content -LiteralPath $Path -Raw).Trim())
}

if ([string]::IsNullOrWhiteSpace($env:PAYLOAD_KEY_B64)) {
    throw 'PAYLOAD_KEY_B64 is missing.'
}

$RepositoryRoot = [IO.Path]::GetFullPath($RepositoryRoot)
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)

if (Test-Path -LiteralPath $OutputDirectory) {
    Remove-Item -LiteralPath $OutputDirectory -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null

$secret = [Convert]::FromBase64String($env:PAYLOAD_KEY_B64)
$privateContext = [Text.Encoding]::UTF8.GetBytes('ZDB-WPF-AUDIO-X25519-V1')
$privateInput = Join-Bytes @($privateContext, [byte[]]@(0), $secret)
$privateRaw = [Security.Cryptography.SHA256]::HashData($privateInput)
$privatePrefix = [Convert]::FromHexString('302e020100300506032b656e04220420')
$privateDer = Join-Bytes @($privatePrefix, $privateRaw)
$privatePath = Join-Path $OutputDirectory 'private.der'
[IO.File]::WriteAllBytes($privatePath, $privateDer)

$ephemeralPath = Join-Path $RepositoryRoot 'boundary-v1.ephemeral-public.b64'
$saltPath = Join-Path $RepositoryRoot 'boundary-v1.salt.b64'
$ivPath = Join-Path $RepositoryRoot 'boundary-v1.iv.b64'
$tagPath = Join-Path $RepositoryRoot 'boundary-v1.tag.b64'
$cipherHashPath = Join-Path $RepositoryRoot 'boundary-v1.cipher.sha256'
$plainHashPath = Join-Path $RepositoryRoot 'boundary-v1.plain.sha256'

foreach ($required in @($ephemeralPath, $saltPath, $ivPath, $tagPath, $cipherHashPath, $plainHashPath)) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "Required encrypted-payload file is missing: $required"
    }
}

$ephemeralRaw = Read-Base64 $ephemeralPath
$peerPrefix = [Convert]::FromHexString('302a300506032b656e032100')
$peerPath = Join-Path $OutputDirectory 'peer.der'
[IO.File]::WriteAllBytes($peerPath, (Join-Bytes @($peerPrefix, $ephemeralRaw)))

$opensslCommand = Get-Command openssl.exe -ErrorAction SilentlyContinue
$openssl = if ($null -ne $opensslCommand) {
    $opensslCommand.Source
}
else {
    'C:\Program Files\Git\usr\bin\openssl.exe'
}

if (-not (Test-Path -LiteralPath $openssl)) {
    throw "OpenSSL is missing: $openssl"
}

$sharedPath = Join-Path $OutputDirectory 'shared.bin'
& $openssl pkeyutl -derive `
    -inkey $privatePath -keyform DER `
    -peerkey $peerPath -peerform DER `
    -out $sharedPath
if ($LASTEXITCODE -ne 0) {
    throw "X25519 derive failed with exit code $LASTEXITCODE."
}

$shared = [IO.File]::ReadAllBytes($sharedPath)
$salt = Read-Base64 $saltPath
$iv = Read-Base64 $ivPath
$tag = Read-Base64 $tagPath

$cipherParts = Get-ChildItem -LiteralPath $RepositoryRoot -Filter 'boundary-v1.cipher.part*.b64' -File | Sort-Object Name
if ($cipherParts.Count -eq 0) {
    throw 'No boundary ciphertext parts were found.'
}
$cipherText = (($cipherParts | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw }) -join '').Trim()
$cipher = [Convert]::FromBase64String($cipherText)

$cipherHash = ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cipher))).ToLowerInvariant()
$expectedCipherHash = (Get-Content -LiteralPath $cipherHashPath -Raw).Trim().ToLowerInvariant()
if ($cipherHash -ne $expectedCipherHash) {
    throw "Cipher SHA-256 mismatch. Expected $expectedCipherHash, got $cipherHash."
}

$prk = Hmac-Sha256 $salt $shared
$info = [Text.Encoding]::UTF8.GetBytes('ZDB-WPF-AUDIO-BOUNDARY-PAYLOAD-V1')
$t1 = Hmac-Sha256 $prk (Join-Bytes @($info, [byte[]]@(1)))
$t2 = Hmac-Sha256 $prk (Join-Bytes @($t1, $info, [byte[]]@(2)))
$encryptionKey = $t1
$authenticationKey = $t2

$aad = Join-Bytes @([Text.Encoding]::UTF8.GetBytes('ZDB-WPF-AUDIO-BOUNDARY-V1'), [byte[]]@(0))
$expectedTag = Hmac-Sha256 $authenticationKey (Join-Bytes @($aad, $ephemeralRaw, $salt, $iv, $cipher))
$expectedTagHex = [Convert]::ToHexString([byte[]]$expectedTag)
$actualTagHex = [Convert]::ToHexString([byte[]]$tag)
if (-not [string]::Equals($expectedTagHex, $actualTagHex, [StringComparison]::Ordinal)) {
    throw 'Payload HMAC mismatch.'
}

$aes = [Security.Cryptography.Aes]::Create()
try {
    $aes.Mode = [Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = $encryptionKey
    $aes.IV = $iv
    $decryptor = $aes.CreateDecryptor()
    try {
        $plain = $decryptor.TransformFinalBlock($cipher, 0, $cipher.Length)
    }
    finally {
        $decryptor.Dispose()
    }
}
finally {
    $aes.Dispose()
}

$plainHash = ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($plain))).ToLowerInvariant()
$expectedPlainHash = (Get-Content -LiteralPath $plainHashPath -Raw).Trim().ToLowerInvariant()
if ($plainHash -ne $expectedPlainHash) {
    throw "Payload SHA-256 mismatch. Expected $expectedPlainHash, got $plainHash."
}

$zipPath = Join-Path $OutputDirectory 'payload.zip'
[IO.File]::WriteAllBytes($zipPath, $plain)
$extractPath = Join-Path $OutputDirectory 'payload'
Expand-Archive -LiteralPath $zipPath -DestinationPath $extractPath

$runnerPath = Join-Path $extractPath 'wpf_audio_boundary_v1\run.ps1'
$integrityRunnerPath = Join-Path $extractPath 'wpf_audio_boundary_v1\integrity-tools\run-wpf-audio-boundary.ps1'
foreach ($required in @($runnerPath, $integrityRunnerPath)) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "Decrypted payload is incomplete: $required"
    }
}

$receiptPath = Join-Path $OutputDirectory 'decrypt-receipt.txt'
@(
    "PAYLOAD_SHA256=$plainHash"
    "CIPHER_SHA256=$cipherHash"
    "PAYLOAD_BYTES=$($plain.Length)"
    "CIPHER_BYTES=$($cipher.Length)"
    "CIPHER_PARTS=$($cipherParts.Count)"
    'PAYLOAD_AUTHENTICATION=PASS'
) | Set-Content -Encoding utf8 $receiptPath

if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_OUTPUT)) {
    @(
        "private_root=$extractPath"
        "private_zip=$zipPath"
        "private_work=$OutputDirectory"
        "receipt=$receiptPath"
    ) | Out-File -Encoding utf8 -FilePath $env:GITHUB_OUTPUT -Append
}

Write-Host "PAYLOAD_AUTHENTICATION=PASS payloadSha256=$plainHash cipherSha256=$cipherHash parts=$($cipherParts.Count)"
