param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('net10.0-windows','net11.0-windows')]
    [string]$TargetFramework,

    [Parameter(Mandatory = $true)]
    [string]$SdkVersion,

    [Parameter(Mandatory = $true)]
    [string]$RuntimeVersion,

    [Parameter(Mandatory = $true)]
    [string]$PresentationVersion,

    [Parameter(Mandatory = $true)]
    [int]$Repeat
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Hmac-Sha256 {
    param([byte[]]$Key, [byte[]]$Data)
    $hmac = [Security.Cryptography.HMACSHA256]::new($Key)
    try { return $hmac.ComputeHash($Data) }
    finally { $hmac.Dispose() }
}

function Join-Bytes {
    param([byte[][]]$Arrays)
    $length = 0
    foreach ($array in $Arrays) { $length += $array.Length }
    $result = [byte[]]::new($length)
    $offset = 0
    foreach ($array in $Arrays) {
        [Buffer]::BlockCopy($array, 0, $result, $offset, $array.Length)
        $offset += $array.Length
    }
    return $result
}

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Assert-Equal {
    param($Actual, $Expected, [string]$Message)
    if ($Actual -ne $Expected) {
        throw "$Message. Actual=[$Actual] Expected=[$Expected]"
    }
}

function Verify-Manifest {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$ManifestPath
    )

    $count = 0
    foreach ($line in Get-Content -LiteralPath $ManifestPath) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -notmatch '^([0-9a-f]{64})  (.+)$') {
            throw "Invalid manifest line: $line"
        }
        $expected = $Matches[1]
        $relative = $Matches[2].Replace('/', [IO.Path]::DirectorySeparatorChar)
        $candidate = Join-Path $Root $relative
        if (-not (Test-Path -LiteralPath $candidate)) {
            throw "Manifest file missing: $relative"
        }
        $actual = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "Manifest mismatch: $relative actual=$actual expected=$expected"
        }
        $count++
    }
    return $count
}

$repositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$work = Join-Path $env:RUNNER_TEMP "wpf-boundary-private-$($TargetFramework.Replace('.','_'))-r$Repeat"
$evidence = Join-Path $env:RUNNER_TEMP "wpf-boundary-evidence-$($TargetFramework.Replace('.','_'))-r$Repeat"
$stage = Join-Path $env:RUNNER_TEMP "wpf-boundary-stage-$($TargetFramework.Replace('.','_'))-r$Repeat"
$evidenceZip = Join-Path $env:RUNNER_TEMP "wpf-boundary-evidence-$($TargetFramework.Replace('.','_'))-r$Repeat.zip"
$artifact = Join-Path $env:RUNNER_TEMP "wpf-boundary-encrypted-$($TargetFramework.Replace('.','_'))-r$Repeat"
foreach ($path in @($work, $evidence, $stage, $artifact, $evidenceZip)) {
    if (Test-Path -LiteralPath $path) { Remove-Item -Recurse -Force $path }
}
New-Item -ItemType Directory -Force -Path $work, $evidence, $stage, $artifact | Out-Null

# Decrypt the already proven HMAC-valid private revision-three payload.
if ([string]::IsNullOrWhiteSpace($env:PAYLOAD_KEY_B64)) {
    throw 'PAYLOAD_KEY_B64 is missing'
}
$secret = [Convert]::FromBase64String($env:PAYLOAD_KEY_B64)
$privateContext = [Text.Encoding]::UTF8.GetBytes('ZDB-WPF-AUDIO-X25519-V1')
$privateInput = Join-Bytes @($privateContext, [byte[]]@(0), $secret)
$privateRaw = [Security.Cryptography.SHA256]::HashData($privateInput)
$privatePrefix = [Convert]::FromHexString('302e020100300506032b656e04220420')
$privateDer = Join-Path $work 'private.der'
[IO.File]::WriteAllBytes($privateDer, (Join-Bytes @($privatePrefix, $privateRaw)))

$ephemeralRaw = [Convert]::FromBase64String((Get-Content (Join-Path $repositoryRoot 'boundary-v1.ephemeral-public.b64') -Raw).Trim())
$peerPrefix = [Convert]::FromHexString('302a300506032b656e032100')
$peerDer = Join-Path $work 'peer.der'
[IO.File]::WriteAllBytes($peerDer, (Join-Bytes @($peerPrefix, $ephemeralRaw)))

$openssl = (Get-Command openssl.exe -ErrorAction SilentlyContinue).Source
if ([string]::IsNullOrWhiteSpace($openssl)) {
    $openssl = 'C:\Program Files\Git\usr\bin\openssl.exe'
}
Assert-True (Test-Path -LiteralPath $openssl) "OpenSSL missing: $openssl"
$sharedPath = Join-Path $work 'shared.bin'
& $openssl pkeyutl -derive -inkey $privateDer -keyform DER -peerkey $peerDer -peerform DER -out $sharedPath
if ($LASTEXITCODE -ne 0) { throw "X25519 derive failed: $LASTEXITCODE" }

$shared = [IO.File]::ReadAllBytes($sharedPath)
$salt = [Convert]::FromBase64String((Get-Content (Join-Path $repositoryRoot 'boundary-v1.salt.b64') -Raw).Trim())
$iv = [Convert]::FromBase64String((Get-Content (Join-Path $repositoryRoot 'boundary-v1.iv.b64') -Raw).Trim())
$cipherText = ((Get-ChildItem -LiteralPath $repositoryRoot -Filter 'boundary-v1.cipher.part*.b64' -File | Sort-Object Name | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw }) -join '').Trim()
$cipher = [Convert]::FromBase64String($cipherText)
$tag = [Convert]::FromBase64String((Get-Content (Join-Path $repositoryRoot 'boundary-v1.tag.b64') -Raw).Trim())
$cipherHash = ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cipher))).ToLowerInvariant()
$declaredCipherHash = (Get-Content (Join-Path $repositoryRoot 'boundary-v1.cipher.sha256') -Raw).Trim().ToLowerInvariant()
Assert-Equal $cipherHash $declaredCipherHash 'Cipher SHA mismatch'

$prk = Hmac-Sha256 $salt $shared
$info = [Text.Encoding]::UTF8.GetBytes('ZDB-WPF-AUDIO-BOUNDARY-PAYLOAD-V1')
$t1 = Hmac-Sha256 $prk (Join-Bytes @($info, [byte[]]@(1)))
$t2 = Hmac-Sha256 $prk (Join-Bytes @($t1, $info, [byte[]]@(2)))
$encKey = $t1
$macKey = $t2
$aad = Join-Bytes @([Text.Encoding]::UTF8.GetBytes('ZDB-WPF-AUDIO-BOUNDARY-V1'), [byte[]]@(0))
$expectedTag = Hmac-Sha256 $macKey (Join-Bytes @($aad, $ephemeralRaw, $salt, $iv, $cipher))
$expectedTagHex = [Convert]::ToHexString([byte[]]$expectedTag)
$actualTagHex = [Convert]::ToHexString([byte[]]$tag)
Assert-Equal $actualTagHex $expectedTagHex 'Payload HMAC mismatch'

$aes = [Security.Cryptography.Aes]::Create()
try {
    $aes.Mode = [Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = $encKey
    $aes.IV = $iv
    $decryptor = $aes.CreateDecryptor()
    try { $plain = $decryptor.TransformFinalBlock($cipher, 0, $cipher.Length) }
    finally { $decryptor.Dispose() }
}
finally { $aes.Dispose() }

$plainHash = ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($plain))).ToLowerInvariant()
$declaredPlainHash = (Get-Content (Join-Path $repositoryRoot 'boundary-v1.plain.sha256') -Raw).Trim().ToLowerInvariant()
Assert-Equal $plainHash $declaredPlainHash 'Payload SHA mismatch'
$privateZip = Join-Path $work 'payload.zip'
[IO.File]::WriteAllBytes($privateZip, $plain)
$extract = Join-Path $work 'payload'
Expand-Archive -LiteralPath $privateZip -DestinationPath $extract
$privateSourceRoot = Join-Path $extract 'wpf_audio_boundary_v1'
$sourceManifest = Join-Path $privateSourceRoot 'SOURCE_SHA256SUMS.txt'
Assert-True (Test-Path -LiteralPath $sourceManifest) 'Private source manifest missing'
$sourceEntriesBefore = Verify-Manifest -Root $privateSourceRoot -ManifestPath $sourceManifest

# Apply the minimal, fully receipted build-only patch discovered by the first Windows runs.
$runner = Join-Path $privateSourceRoot 'run.ps1'
$runnerText = Get-Content -LiteralPath $runner -Raw
$unicodeAnchor = '/DUNICODE /D_UNICODE /utf-8'
$linkAnchor = 'ole32.lib advapi32.lib uuid.lib"'
$unicodeCount = ([regex]::Matches($runnerText, [regex]::Escape($unicodeAnchor))).Count
$linkCount = ([regex]::Matches($runnerText, [regex]::Escape($linkAnchor))).Count
Assert-Equal $unicodeCount 2 'Unexpected Unicode compile-anchor count'
Assert-Equal $linkCount 1 'Unexpected producer link-anchor count'
$originalRunnerSha = (Get-FileHash -LiteralPath $runner -Algorithm SHA256).Hash.ToLowerInvariant()
$patchedRunnerText = $runnerText.Replace($unicodeAnchor, '/utf-8').Replace($linkAnchor, 'ole32.lib advapi32.lib uuid.lib user32.lib"')
Set-Content -LiteralPath $runner -Value $patchedRunnerText -Encoding utf8 -NoNewline
$patchedRunnerSha = (Get-FileHash -LiteralPath $runner -Algorithm SHA256).Hash.ToLowerInvariant()
Assert-True ($patchedRunnerSha -ne $originalRunnerSha) 'Runner patch produced no change'

$manifestMatches = 0
$patchedManifestLines = foreach ($line in Get-Content -LiteralPath $sourceManifest) {
    if ($line -match '^[0-9a-f]{64}  run\.ps1$') {
        $manifestMatches++
        "$patchedRunnerSha  run.ps1"
    }
    else { $line }
}
Assert-Equal $manifestMatches 1 'Unexpected run.ps1 source-manifest count'
$patchedManifestLines | Set-Content -LiteralPath $sourceManifest -Encoding ascii
$sourceEntriesAfter = Verify-Manifest -Root $privateSourceRoot -ManifestPath $sourceManifest
Assert-Equal $sourceEntriesAfter $sourceEntriesBefore 'Source manifest entry count changed'
$patchedSourceManifestSha = (Get-FileHash -LiteralPath $sourceManifest -Algorithm SHA256).Hash.ToLowerInvariant()

$patchReceipt = Join-Path $work 'patch-receipt.txt'
@(
    'SCHEMA=wpf-boundary-runtime-build-patch/v1'
    "GITHUB_SHA=$env:GITHUB_SHA"
    "ORIGINAL_RUNNER_SHA256=$originalRunnerSha"
    "PATCHED_RUNNER_SHA256=$patchedRunnerSha"
    "PATCHED_SOURCE_MANIFEST_SHA256=$patchedSourceManifestSha"
    "SOURCE_MANIFEST_ENTRIES=$sourceEntriesAfter"
    "UNICODE_ANCHOR_COUNT=$unicodeCount"
    "LINK_ANCHOR_COUNT=$linkCount"
    'PATCH_UNICODE_DEFINES=REMOVED'
    'PATCH_USER32_LINK=ADDED'
    'RUNTIME_BUILD_PATCH_GATE=PASS'
) | Set-Content -LiteralPath $patchReceipt -Encoding ascii

$decryptReceipt = Join-Path $work 'decrypt-receipt.txt'
@(
    "PAYLOAD_SHA256=$plainHash"
    "CIPHER_SHA256=$cipherHash"
    "SOURCE_MANIFEST_ENTRIES=$sourceEntriesBefore"
    'PAYLOAD_AUTHENTICATION=PASS'
) | Set-Content -LiteralPath $decryptReceipt -Encoding ascii

# Run the exact boundary matrix.
$runnerConsole = Join-Path $env:RUNNER_TEMP "wpf-boundary-console-$($TargetFramework.Replace('.','_'))-r$Repeat.txt"
if (Test-Path -LiteralPath $runnerConsole) { Remove-Item -Force $runnerConsole }
& $runner `
    -TargetFramework $TargetFramework `
    -SdkVersion $SdkVersion `
    -RuntimeVersion $RuntimeVersion `
    -PresentationVersion $PresentationVersion `
    -EvidenceDirectory $evidence `
    -Port 18190 *>&1 | Tee-Object -FilePath $runnerConsole
if ($LASTEXITCODE -ne 0) { throw "Boundary runner failed: $LASTEXITCODE" }
Assert-True ([bool](Select-String -Path $runnerConsole -SimpleMatch 'FINAL_BOUNDARY_GATE=PASS' -Quiet)) 'Final boundary marker missing'
Copy-Item -Force $runnerConsole (Join-Path $evidence 'runner-console.txt')

$summaryPath = Join-Path $evidence 'summary.json'
Assert-True (Test-Path -LiteralPath $summaryPath) 'Summary missing'
$summary = Get-Content -LiteralPath $summaryPath -Raw | ConvertFrom-Json
Assert-Equal $summary.finalGate 'PASS' 'Summary final gate failed'
Assert-Equal $summary.lowToMediumBoundary 'PASS' 'Low-to-Medium boundary failed'
Assert-Equal $summary.typedControl 'PASS' 'Typed control failed'
Assert-Equal $summary.benignWaveControl 'PASS' 'Benign WAV control failed'
Assert-Equal $summary.runtimeVersion $RuntimeVersion 'Summary runtime mismatch'

# Build and verify a sealed evidence package.
Copy-Item -Recurse -Force (Join-Path $evidence '*') $stage
Copy-Item -Recurse -Force $privateSourceRoot (Join-Path $stage 'private-payload-source')
Copy-Item -Force $decryptReceipt, $patchReceipt $stage
@(
    "TARGET_FRAMEWORK=$TargetFramework"
    "SDK_VERSION=$SdkVersion"
    "RUNTIME_VERSION=$RuntimeVersion"
    "PRESENTATION_VERSION=$PresentationVersion"
    "REPEAT=$Repeat"
    "GITHUB_RUN_ID=$env:GITHUB_RUN_ID"
    "GITHUB_RUN_ATTEMPT=$env:GITHUB_RUN_ATTEMPT"
    "GITHUB_SHA=$env:GITHUB_SHA"
    "RUNNER_OS=$env:RUNNER_OS"
    "RUNNER_ARCH=$env:RUNNER_ARCH"
) | Set-Content -Encoding ascii (Join-Path $stage 'job-receipt.txt')

$packageManifest = Join-Path $stage 'PACKAGE_SHA256SUMS.txt'
Get-ChildItem -LiteralPath $stage -Recurse -File |
    Where-Object Name -ne 'PACKAGE_SHA256SUMS.txt' |
    Sort-Object FullName |
    ForEach-Object {
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $($_.FullName.Substring($stage.Length + 1).Replace('\','/'))"
    } | Set-Content -Encoding ascii $packageManifest
$packageManifestEntries = Verify-Manifest -Root $stage -ManifestPath $packageManifest

Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $evidenceZip -CompressionLevel Optimal
$evidencePlain = [IO.File]::ReadAllBytes($evidenceZip)
$masterInput = Join-Bytes @([Text.Encoding]::UTF8.GetBytes('ZDB-WPF-AUDIO-BOUNDARY-EVIDENCE-V1'), [byte[]]@(0), $plain)
$master = [Security.Cryptography.SHA256]::HashData($masterInput)
$evidenceEncKey = Hmac-Sha256 $master ([Text.Encoding]::UTF8.GetBytes('enc'))
$evidenceMacKey = Hmac-Sha256 $master ([Text.Encoding]::UTF8.GetBytes('mac'))
$evidenceIv = [byte[]]::new(16)
[Security.Cryptography.RandomNumberGenerator]::Fill($evidenceIv)
$aes = [Security.Cryptography.Aes]::Create()
try {
    $aes.Mode = [Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = $evidenceEncKey
    $aes.IV = $evidenceIv
    $encryptor = $aes.CreateEncryptor()
    try { $evidenceCipher = $encryptor.TransformFinalBlock($evidencePlain, 0, $evidencePlain.Length) }
    finally { $encryptor.Dispose() }
}
finally { $aes.Dispose() }
$evidenceAad = Join-Bytes @([Text.Encoding]::UTF8.GetBytes('ZDB-WPF-AUDIO-BOUNDARY-EVIDENCE-V1'), [byte[]]@(0))
$evidenceTag = Hmac-Sha256 $evidenceMacKey (Join-Bytes @($evidenceAad, $evidenceIv, $evidenceCipher))
[IO.File]::WriteAllBytes((Join-Path $artifact 'evidence.enc'), $evidenceCipher)
[IO.File]::WriteAllText((Join-Path $artifact 'evidence.iv.b64'), [Convert]::ToBase64String($evidenceIv) + "`n")
[IO.File]::WriteAllText((Join-Path $artifact 'evidence.tag.b64'), [Convert]::ToBase64String($evidenceTag) + "`n")
$evidencePlainSha = ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($evidencePlain))).ToLowerInvariant()
$evidenceCipherSha = ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($evidenceCipher))).ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path $artifact 'evidence.plain.sha256'), $evidencePlainSha + "`n")
[IO.File]::WriteAllText((Join-Path $artifact 'evidence.cipher.sha256'), $evidenceCipherSha + "`n")
$artifactMetadata = [ordered]@{
    schema = 'wpf-audio-boundary-encrypted-evidence/v2'
    scheme = 'AES-256-CBC+HMAC-SHA256'
    targetFramework = $TargetFramework
    sdkVersion = $SdkVersion
    runtimeVersion = $RuntimeVersion
    presentationVersion = $PresentationVersion
    repeat = $Repeat
    runId = $env:GITHUB_RUN_ID
    runAttempt = $env:GITHUB_RUN_ATTEMPT
    commit = $env:GITHUB_SHA
    payloadPlainSha256 = $plainHash
    originalRunnerSha256 = $originalRunnerSha
    patchedRunnerSha256 = $patchedRunnerSha
    presentationCoreSha256 = $summary.presentationCoreSha256
    packageManifestEntries = $packageManifestEntries
    evidencePlainSha256 = $evidencePlainSha
    evidenceCipherSha256 = $evidenceCipherSha
    lowToMediumBoundary = $summary.lowToMediumBoundary
    typedControl = $summary.typedControl
    benignWaveControl = $summary.benignWaveControl
    finalGate = $summary.finalGate
}
$artifactMetadata | ConvertTo-Json -Depth 10 | Set-Content -Encoding utf8 (Join-Path $artifact 'metadata.json')

"ENCRYPTED_ARTIFACT=$artifact" | Out-File -Encoding utf8 -FilePath $env:GITHUB_ENV -Append
"BOUNDARY_FINAL_GATE=PASS" | Out-File -Encoding utf8 -FilePath $env:GITHUB_ENV -Append
Write-Host "PAYLOAD_AUTHENTICATION=PASS"
Write-Host "RUNTIME_BUILD_PATCH_GATE=PASS"
Write-Host "EVIDENCE_MANIFEST_GATE=PASS entries=$packageManifestEntries"
Write-Host "LOW_TO_MEDIUM_BOUNDARY=PASS"
Write-Host "TYPED_CONTROL=PASS"
Write-Host "BENIGN_WAV_CONTROL=PASS"
Write-Host "FINAL_CLEANROOM_GATE=PASS"
