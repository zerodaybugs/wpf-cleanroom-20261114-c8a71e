param(
    [Parameter(Mandatory = $true)]
    [string]$PrivateRoot,

    [Parameter(Mandatory = $true)]
    [string]$PrivateWork,

    [Parameter(Mandatory = $true)]
    [string]$TargetFramework,

    [Parameter(Mandatory = $true)]
    [string]$SdkVersion,

    [Parameter(Mandatory = $true)]
    [string]$RuntimeVersion,

    [Parameter(Mandatory = $true)]
    [string]$PresentationVersion,

    [Parameter(Mandatory = $true)]
    [string]$EvidenceDirectory,

    [int]$Port = 18190
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-SafeDiagnostics {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Root
    )

    if (-not (Test-Path -LiteralPath $Root)) {
        return "DIAGNOSTICS_ROOT_MISSING=$Root"
    }

    $builder = [Text.StringBuilder]::new()
    $files = Get-ChildItem -LiteralPath $Root -Recurse -File |
        Where-Object {
            $_.Extension -in @('.log', '.txt', '.json', '.xml') -and
            $_.Length -le 1048576
        } |
        Sort-Object FullName

    foreach ($file in $files) {
        $relative = [IO.Path]::GetRelativePath($Root, $file.FullName).Replace('\', '/')
        [void]$builder.AppendLine("===== DIAGNOSTIC_FILE=$relative BYTES=$($file.Length) =====")
        try {
            $text = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop
            if ($text.Length -gt 131072) {
                $text = $text.Substring($text.Length - 131072)
                [void]$builder.AppendLine('DIAGNOSTIC_TRUNCATED_TO_LAST_131072_CHARS=1')
            }
            [void]$builder.AppendLine($text)
        }
        catch {
            [void]$builder.AppendLine("DIAGNOSTIC_READ_ERROR=$($_.Exception.Message)")
        }
    }

    if ($files.Count -eq 0) {
        [void]$builder.AppendLine('DIAGNOSTIC_FILES_FOUND=0')
    }
    else {
        [void]$builder.AppendLine("DIAGNOSTIC_FILES_FOUND=$($files.Count)")
    }

    return $builder.ToString()
}

$PrivateRoot = [IO.Path]::GetFullPath($PrivateRoot)
$PrivateWork = [IO.Path]::GetFullPath($PrivateWork)
$EvidenceDirectory = [IO.Path]::GetFullPath($EvidenceDirectory)

if (Test-Path -LiteralPath $EvidenceDirectory) {
    Remove-Item -LiteralPath $EvidenceDirectory -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $EvidenceDirectory | Out-Null

$runner = Join-Path $PrivateRoot 'wpf_audio_boundary_v1\run.ps1'
if (-not (Test-Path -LiteralPath $runner)) {
    throw "Boundary runner is missing: $runner"
}

$payloadWork = Split-Path -Parent $runner
$payloadIntegrityTools = Join-Path $payloadWork 'integrity-tools'
$payloadIntegrityRunner = Join-Path $payloadIntegrityTools 'run-wpf-audio-boundary.ps1'
if (-not (Test-Path -LiteralPath $payloadIntegrityRunner)) {
    throw "Payload integrity runner is missing: $payloadIntegrityRunner"
}

# The encrypted receiver source was generated without an explicit System.IO
# import. The security logic is unchanged; this deterministic source-normalizing
# patch only restores the framework type names (Stream, File, Path, Directory,
# FileStream) needed for the receiver to compile on the clean Windows runner.
$receiverProgram = Join-Path $payloadWork 'harness\WpfAudioReceiver\Program.cs'
if (-not (Test-Path -LiteralPath $receiverProgram)) {
    throw "WpfAudioReceiver source is missing: $receiverProgram"
}
$receiverBeforeHash = (Get-FileHash -LiteralPath $receiverProgram -Algorithm SHA256).Hash.ToLowerInvariant()
$receiverText = Get-Content -LiteralPath $receiverProgram -Raw
$receiverImportAdded = $false
if ($receiverText -notmatch '(?m)^using System\.IO;\s*$') {
    $receiverText = "using System.IO;`r`n" + $receiverText
    [IO.File]::WriteAllText($receiverProgram, $receiverText, [Text.UTF8Encoding]::new($false))
    $receiverImportAdded = $true
}
$receiverAfterHash = (Get-FileHash -LiteralPath $receiverProgram -Algorithm SHA256).Hash.ToLowerInvariant()
@(
    "RECEIVER_PROGRAM=$receiverProgram"
    "RECEIVER_SHA256_BEFORE=$receiverBeforeHash"
    "RECEIVER_SHA256_AFTER=$receiverAfterHash"
    "SYSTEM_IO_IMPORT_ADDED=$receiverImportAdded"
    'RECEIVER_SOURCE_NORMALIZATION_GATE=PASS'
) | Set-Content -Encoding utf8 (Join-Path $EvidenceDirectory 'receiver-source-normalization-receipt.txt')

$compatibilityIntegrityTools = Join-Path $PrivateWork 'integrity-tools'
if (Test-Path -LiteralPath $compatibilityIntegrityTools) {
    Remove-Item -LiteralPath $compatibilityIntegrityTools -Recurse -Force
}
Copy-Item -LiteralPath $payloadIntegrityTools -Destination $compatibilityIntegrityTools -Recurse -Force
$compatibilityIntegrityRunner = Join-Path $compatibilityIntegrityTools 'run-wpf-audio-boundary.ps1'
if (-not (Test-Path -LiteralPath $compatibilityIntegrityRunner)) {
    throw "Compatibility integrity runner copy failed: $compatibilityIntegrityRunner"
}

$privateScripts = Get-ChildItem -LiteralPath $PrivateRoot -Recurse -File -Filter '*.ps1' | Sort-Object FullName
$privateScripts += Get-ChildItem -LiteralPath $compatibilityIntegrityTools -Recurse -File -Filter '*.ps1' | Sort-Object FullName
$privateScripts = $privateScripts | Sort-Object FullName -Unique
foreach ($scriptFile in $privateScripts) {
    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile(
        $scriptFile.FullName,
        [ref]$tokens,
        [ref]$parseErrors)
    if ($parseErrors.Count -ne 0) {
        $details = ($parseErrors | ForEach-Object {
            "file=$($scriptFile.FullName) line=$($_.Extent.StartLineNumber) column=$($_.Extent.StartColumnNumber) text=$($_.Extent.Text) message=$($_.Message)"
        }) -join "`n"
        throw "Private parser validation failed:`n$details"
    }
}

@(
    "RUNNER_SHA256=$((Get-FileHash -LiteralPath $runner -Algorithm SHA256).Hash.ToLowerInvariant())"
    "INTEGRITY_RUNNER_SHA256=$((Get-FileHash -LiteralPath $payloadIntegrityRunner -Algorithm SHA256).Hash.ToLowerInvariant())"
    "COMPATIBILITY_INTEGRITY_RUNNER_SHA256=$((Get-FileHash -LiteralPath $compatibilityIntegrityRunner -Algorithm SHA256).Hash.ToLowerInvariant())"
    "PRIVATE_SCRIPTS_VALIDATED=$($privateScripts.Count)"
    "PRIVATE_WORK=$PrivateWork"
    "PAYLOAD_WORK=$payloadWork"
    'RUNNER_LAYOUT_GATE=PASS'
) | Set-Content -Encoding utf8 (Join-Path $EvidenceDirectory 'runner-layout-receipt.txt')

$consolePath = Join-Path ([IO.Path]::GetTempPath()) ("wpf-audio-boundary-console-{0}.txt" -f [Guid]::NewGuid().ToString('N'))
$previousPrivateWork = $env:PRIVATE_WORK
$invocationError = $null
$nativeExitCode = 0
try {
    $env:PRIVATE_WORK = $PrivateWork
    $global:LASTEXITCODE = 0
    & $runner `
        -TargetFramework $TargetFramework `
        -SdkVersion $SdkVersion `
        -RuntimeVersion $RuntimeVersion `
        -PresentationVersion $PresentationVersion `
        -EvidenceDirectory $EvidenceDirectory `
        -Port $Port *>&1 | Tee-Object -FilePath $consolePath
    $nativeExitCode = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
}
catch {
    $invocationError = $_
    ($_ | Out-String) | Add-Content -Encoding utf8 $consolePath
}
finally {
    $env:PRIVATE_WORK = $previousPrivateWork
}

if (-not (Test-Path -LiteralPath $consolePath)) {
    'runner console missing' | Set-Content -Encoding utf8 $consolePath
}

$consoleText = Get-Content -LiteralPath $consolePath -Raw
Copy-Item -LiteralPath $consolePath -Destination (Join-Path $EvidenceDirectory 'runner-console.txt') -Force
Remove-Item -LiteralPath $consolePath -Force

$markerPresent = $consoleText -match 'FINAL_BOUNDARY_GATE=PASS'
$failed = $null -ne $invocationError -or $nativeExitCode -ne 0 -or -not $markerPresent
if ($failed) {
    $diagnostics = Get-SafeDiagnostics -Root $EvidenceDirectory
    Write-Host '===== BOUNDARY_RUNNER_CONSOLE_BEGIN ====='
    Write-Host $consoleText
    Write-Host '===== BOUNDARY_RUNNER_CONSOLE_END ====='
    Write-Host '===== SAFE_DIAGNOSTICS_BEGIN ====='
    Write-Host $diagnostics
    Write-Host '===== SAFE_DIAGNOSTICS_END ====='

    $reason = if ($null -ne $invocationError) {
        "exception=$($invocationError.Exception.Message)"
    }
    elseif ($nativeExitCode -ne 0) {
        "nativeExitCode=$nativeExitCode"
    }
    else {
        'finalMarkerMissing=1'
    }
    throw "Boundary runner failed: $reason"
}

@(
    "TARGET_FRAMEWORK=$TargetFramework"
    "SDK_VERSION=$SdkVersion"
    "RUNTIME_VERSION=$RuntimeVersion"
    "PRESENTATION_VERSION=$PresentationVersion"
    "PORT=$Port"
    "PRIVATE_SCRIPTS_VALIDATED=$($privateScripts.Count)"
    "RECEIVER_SHA256_BEFORE=$receiverBeforeHash"
    "RECEIVER_SHA256_AFTER=$receiverAfterHash"
    "SYSTEM_IO_IMPORT_ADDED=$receiverImportAdded"
    'WINDOWS_BOUNDARY_MATRIX=PASS'
) | Set-Content -Encoding utf8 (Join-Path $EvidenceDirectory 'matrix-receipt.txt')

if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_OUTPUT)) {
    "evidence_directory=$EvidenceDirectory" | Out-File -Encoding utf8 -FilePath $env:GITHUB_OUTPUT -Append
}

Write-Host "WINDOWS_BOUNDARY_MATRIX=PASS target=$TargetFramework runtime=$RuntimeVersion receiverImportAdded=$receiverImportAdded"
