param(
  [Parameter(Mandatory = $true)][string]$SecretB64,
  [Parameter(Mandatory = $true)][string]$Prefix,
  [Parameter(Mandatory = $true)][string]$OutDir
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

if (Test-Path -LiteralPath $OutDir) {
  Remove-Item -LiteralPath $OutDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

[byte[]]$secret = [Convert]::FromBase64String($SecretB64)
[byte[]]$privateContext = [Text.Encoding]::UTF8.GetBytes('ZDB-WPF-AUDIO-X25519-V1')
[byte[]]$privateInput = Join-ByteArrays -Parts @($privateContext, [byte]0, $secret)
[byte[]]$privateRaw = [Security.Cryptography.SHA256]::HashData($privateInput)
[byte[]]$privatePrefix = [Convert]::FromHexString('302e020100300506032b656e04220420')
[IO.File]::WriteAllBytes(
  (Join-Path $OutDir 'private.der'),
  (Join-ByteArrays -Parts @($privatePrefix, $privateRaw)))

[byte[]]$ephemeralRaw = [Convert]::FromBase64String((Get-Content "$Prefix.ephemeral-public.b64" -Raw).Trim())
[byte[]]$peerPrefix = [Convert]::FromHexString('302a300506032b656e032100')
[IO.File]::WriteAllBytes(
  (Join-Path $OutDir 'peer.der'),
  (Join-ByteArrays -Parts @($peerPrefix, $ephemeralRaw)))

$openssl = (Get-Command openssl.exe -ErrorAction SilentlyContinue).Source
if ([string]::IsNullOrWhiteSpace($openssl)) {
  $openssl = 'C:\Program Files\Git\usr\bin\openssl.exe'
}
if (-not (Test-Path -LiteralPath $openssl)) {
  throw "OpenSSL missing: $openssl"
}

& $openssl pkeyutl -derive `
  -inkey (Join-Path $OutDir 'private.der') -keyform DER `
  -peerkey (Join-Path $OutDir 'peer.der') -peerform DER `
  -out (Join-Path $OutDir 'shared.bin')
if ($LASTEXITCODE -ne 0) {
  throw "X25519 derive failed: $LASTEXITCODE"
}

[byte[]]$shared = [IO.File]::ReadAllBytes((Join-Path $OutDir 'shared.bin'))
[byte[]]$salt = [Convert]::FromBase64String((Get-Content "$Prefix.salt.b64" -Raw).Trim())
[byte[]]$iv = [Convert]::FromBase64String((Get-Content "$Prefix.iv.b64" -Raw).Trim())
[byte[]]$cipher = [Convert]::FromBase64String((Get-Content "$Prefix.cipher.b64" -Raw).Trim())
[byte[]]$tag = [Convert]::FromBase64String((Get-Content "$Prefix.tag.b64" -Raw).Trim())

$cipherHash = ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cipher))).ToLowerInvariant()
$expectedCipherHash = (Get-Content "$Prefix.cipher.sha256" -Raw).Trim().ToLowerInvariant()
if ($cipherHash -ne $expectedCipherHash) {
  throw "Cipher SHA-256 mismatch: $cipherHash"
}

[byte[]]$prk = Invoke-HmacSha256 -Key $salt -Data $shared
[byte[]]$info = [Text.Encoding]::UTF8.GetBytes('ZDB-DOTNET-COOKIECONTAINER-PAYLOAD-V1')
[byte[]]$t1Input = Join-ByteArrays -Parts @($info, [byte]1)
[byte[]]$t1 = Invoke-HmacSha256 -Key $prk -Data $t1Input
[byte[]]$t2Input = Join-ByteArrays -Parts @($t1, $info, [byte]2)
[byte[]]$t2 = Invoke-HmacSha256 -Key $prk -Data $t2Input
[byte[]]$aad = Join-ByteArrays -Parts @([Text.Encoding]::UTF8.GetBytes('ZDB-DOTNET-COOKIECONTAINER-V1'), [byte]0)
[byte[]]$macInput = Join-ByteArrays -Parts @($aad, $ephemeralRaw, $salt, $iv, $cipher)
[byte[]]$expectedTag = Invoke-HmacSha256 -Key $t2 -Data $macInput

$expectedTagHex = [Convert]::ToHexString($expectedTag)
$actualTagHex = [Convert]::ToHexString($tag)
if (-not [string]::Equals($expectedTagHex, $actualTagHex, [StringComparison]::Ordinal)) {
  throw 'Payload HMAC mismatch'
}

$aes = [Security.Cryptography.Aes]::Create()
try {
  $aes.Mode = [Security.Cryptography.CipherMode]::CBC
  $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
  $aes.Key = $t1
  $aes.IV = $iv
  $decryptor = $aes.CreateDecryptor()
  try {
    [byte[]]$plain = $decryptor.TransformFinalBlock($cipher, 0, $cipher.Length)
  }
  finally {
    $decryptor.Dispose()
  }
}
finally {
  $aes.Dispose()
}

$plainHash = ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($plain))).ToLowerInvariant()
$expectedPlainHash = (Get-Content "$Prefix.plain.sha256" -Raw).Trim().ToLowerInvariant()
if ($plainHash -ne $expectedPlainHash) {
  throw "Plaintext SHA-256 mismatch: $plainHash"
}

$zipPath = Join-Path $OutDir 'payload.zip'
[IO.File]::WriteAllBytes($zipPath, $plain)
$extractPath = Join-Path $OutDir 'payload'
Expand-Archive -LiteralPath $zipPath -DestinationPath $extractPath -Force

@(
  "PAYLOAD_SHA256=$plainHash"
  "CIPHER_SHA256=$cipherHash"
  'PAYLOAD_AUTHENTICATION=PASS'
) | Set-Content -Encoding utf8 (Join-Path $OutDir 'decrypt-receipt.txt')
