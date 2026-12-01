param(
  [Parameter(Mandatory = $true)][string]$EvidenceDirectory,
  [Parameter(Mandatory = $true)][string]$PayloadZip,
  [Parameter(Mandatory = $true)][string]$ArtifactDirectory,
  [Parameter(Mandatory = $true)][string]$Label
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-HmacSha256 {
  param(
    [Parameter(Mandatory = $true)][byte[]]$Key,
    [Parameter(Mandatory = $true)][byte[]]$Data
  )

  $hmac = [Security.Cryptography.HMACSHA256]::new($Key)
  try {
    [byte[]]$result = $hmac.ComputeHash($Data)
    return ,$result
  }
  finally {
    $hmac.Dispose()
  }
}

function Join-ByteArrays {
  param([Parameter(Mandatory = $true)][object[]]$Parts)

  $stream = [IO.MemoryStream]::new()
  try {
    foreach ($part in $Parts) {
      [byte[]]$bytes = if ($part -is [byte[]]) {
        $part
      }
      elseif ($part -is [byte]) {
        [byte[]]@($part)
      }
      else {
        [byte[]]$part
      }
      $stream.Write($bytes, 0, $bytes.Length)
    }

    [byte[]]$result = $stream.ToArray()
    return ,$result
  }
  finally {
    $stream.Dispose()
  }
}

if (-not (Test-Path -LiteralPath $EvidenceDirectory)) {
  throw "Evidence directory missing: $EvidenceDirectory"
}
if (-not (Test-Path -LiteralPath $PayloadZip)) {
  throw "Payload ZIP missing: $PayloadZip"
}

$manifest = Join-Path $EvidenceDirectory 'PACKAGE_SHA256SUMS.txt'
Get-ChildItem -LiteralPath $EvidenceDirectory -Recurse -File |
  Where-Object Name -ne 'PACKAGE_SHA256SUMS.txt' |
  Sort-Object FullName |
  ForEach-Object {
    $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $($_.FullName.Substring($EvidenceDirectory.Length + 1).Replace('\','/'))"
  } | Set-Content -Encoding utf8 $manifest

$manifestEntries = 0
foreach ($line in Get-Content -LiteralPath $manifest) {
  if ([string]::IsNullOrWhiteSpace($line)) {
    continue
  }
  if ($line -notmatch '^([0-9a-f]{64})  (.+)$') {
    throw "Invalid package manifest line: $line"
  }

  $expected = $Matches[1]
  $relative = $Matches[2].Replace('/', [IO.Path]::DirectorySeparatorChar)
  $candidate = Join-Path $EvidenceDirectory $relative
  if (-not (Test-Path -LiteralPath $candidate)) {
    throw "Package manifest file missing: $relative"
  }

  $actual = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $expected) {
    throw "Package manifest mismatch: $relative"
  }
  $manifestEntries++
}

$zipPath = Join-Path $env:RUNNER_TEMP "cookie-evidence-$Label.zip"
if (Test-Path -LiteralPath $zipPath) {
  Remove-Item -LiteralPath $zipPath -Force
}
Compress-Archive -Path (Join-Path $EvidenceDirectory '*') -DestinationPath $zipPath -CompressionLevel Optimal

[byte[]]$plain = [IO.File]::ReadAllBytes($zipPath)
[byte[]]$payload = [IO.File]::ReadAllBytes($PayloadZip)
[byte[]]$masterInput = Join-ByteArrays -Parts @(
  [Text.Encoding]::UTF8.GetBytes('ZDB-DOTNET-COOKIECONTAINER-EVIDENCE-V1'),
  [byte]0,
  $payload)
[byte[]]$master = [Security.Cryptography.SHA256]::HashData($masterInput)
[byte[]]$encKey = Invoke-HmacSha256 -Key $master -Data ([Text.Encoding]::UTF8.GetBytes('enc'))
[byte[]]$macKey = Invoke-HmacSha256 -Key $master -Data ([Text.Encoding]::UTF8.GetBytes('mac'))
[byte[]]$iv = [Security.Cryptography.RandomNumberGenerator]::GetBytes(16)

$aes = [Security.Cryptography.Aes]::Create()
try {
  $aes.Mode = [Security.Cryptography.CipherMode]::CBC
  $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
  $aes.Key = $encKey
  $aes.IV = $iv
  $encryptor = $aes.CreateEncryptor()
  try {
    [byte[]]$cipher = $encryptor.TransformFinalBlock($plain, 0, $plain.Length)
  }
  finally {
    $encryptor.Dispose()
  }
}
finally {
  $aes.Dispose()
}

[byte[]]$aad = Join-ByteArrays -Parts @(
  [Text.Encoding]::UTF8.GetBytes('ZDB-DOTNET-COOKIECONTAINER-EVIDENCE-V1'),
  [byte]0)
[byte[]]$tagInput = Join-ByteArrays -Parts @($aad, $iv, $cipher)
[byte[]]$tag = Invoke-HmacSha256 -Key $macKey -Data $tagInput

if (Test-Path -LiteralPath $ArtifactDirectory) {
  Remove-Item -LiteralPath $ArtifactDirectory -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $ArtifactDirectory | Out-Null

[IO.File]::WriteAllBytes((Join-Path $ArtifactDirectory 'evidence.enc'), $cipher)
[IO.File]::WriteAllText((Join-Path $ArtifactDirectory 'evidence.iv.b64'), [Convert]::ToBase64String($iv) + "`n")
[IO.File]::WriteAllText((Join-Path $ArtifactDirectory 'evidence.tag.b64'), [Convert]::ToBase64String($tag) + "`n")
[IO.File]::WriteAllText(
  (Join-Path $ArtifactDirectory 'evidence.plain.sha256'),
  ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($plain))).ToLowerInvariant() + "`n")
[IO.File]::WriteAllText(
  (Join-Path $ArtifactDirectory 'evidence.cipher.sha256'),
  ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cipher))).ToLowerInvariant() + "`n")

@{
  schema = 'dotnet-cookiecontainer-encrypted-evidence/v1'
  label = $Label
  manifest_entries = $manifestEntries
  run_id = $env:GITHUB_RUN_ID
  run_attempt = $env:GITHUB_RUN_ATTEMPT
} | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 (Join-Path $ArtifactDirectory 'metadata.json')

Remove-Item -LiteralPath $zipPath -Force
Write-Host "PACKAGE_MANIFEST_GATE=PASS entries=$manifestEntries"
Write-Host 'EVIDENCE_ENCRYPTION=PASS'
