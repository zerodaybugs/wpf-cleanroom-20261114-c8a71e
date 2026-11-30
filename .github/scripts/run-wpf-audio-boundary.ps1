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

$PrivateRoot = [IO.Path]::GetFullPath($PrivateRoot)
$PrivateWork = [IO.Path]::GetFullPath($PrivateWork)
$EvidenceDirectory = [IO.Path]::GetFullPath($EvidenceDirectory)

if (Test-Path -LiteralPath $EvidenceDirectory) {
    Remove-Item -LiteralPath $EvidenceDirectory -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $EvidenceDirectory | Out-Null

$runnerOriginal = Join-Path $PrivateRoot 'wpf_audio_boundary_v1\run.ps1'
if (-not (Test-Path -LiteralPath $runnerOriginal)) {
    throw "Boundary runner is missing: $runnerOriginal"
}

$tokens = $null
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($runnerOriginal, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -ne 0) {
    $details = ($parseErrors | ForEach-Object {
        "line=$($_.Extent.StartLineNumber) column=$($_.Extent.StartColumnNumber) text=$($_.Extent.Text) message=$($_.Message)"
    }) -join "`n"
    throw "Boundary runner contains PowerShell parser errors:`n$details"
}

$payloadWork = Split-Path -Parent $runnerOriginal
$payloadIntegrityTools = Join-Path $payloadWork 'integrity-tools'
$payloadIntegrityRunner = Join-Path $payloadIntegrityTools 'run-wpf-audio-boundary.ps1'
if (-not (Test-Path -LiteralPath $payloadIntegrityRunner)) {
    throw "Payload integrity runner is missing: $payloadIntegrityRunner"
}

$compatibilityIntegrityTools = Join-Path $PrivateWork 'integrity-tools'
if (Test-Path -LiteralPath $compatibilityIntegrityTools) {
    Remove-Item -LiteralPath $compatibilityIntegrityTools -Recurse -Force
}
Copy-Item -LiteralPath $payloadIntegrityTools -Destination $compatibilityIntegrityTools -Recurse -Force
$compatibilityIntegrityRunner = Join-Path $compatibilityIntegrityTools 'run-wpf-audio-boundary.ps1'
if (-not (Test-Path -LiteralPath $compatibilityIntegrityRunner)) {
    throw "Compatibility integrity runner copy failed: $compatibilityIntegrityRunner"
}

$layoutReceipt = Join-Path $EvidenceDirectory 'runner-layout-receipt.txt'
@(
    "RUNNER_SHA256=$((Get-FileHash -LiteralPath $runnerOriginal -Algorithm SHA256).Hash.ToLowerInvariant())"
    "INTEGRITY_RUNNER_SHA256=$((Get-FileHash -LiteralPath $payloadIntegrityRunner -Algorithm SHA256).Hash.ToLowerInvariant())"
    "RUNNER_PARSE_ERRORS=0"
    "PRIVATE_WORK=$PrivateWork"
    "PAYLOAD_WORK=$payloadWork"
    'RUNNER_LAYOUT_GATE=PASS'
) | Set-Content -Encoding utf8 $layoutReceipt

$consolePath = Join-Path ([IO.Path]::GetTempPath()) ("wpf-audio-boundary-console-{0}.txt" -f [Guid]::NewGuid().ToString('N'))
$previousPrivateWork = $env:PRIVATE_WORK
$scriptExitCode = 0
try {
    $env:PRIVATE_WORK = $PrivateWork
    & $runnerOriginal `
        -TargetFramework $TargetFramework `
        -SdkVersion $SdkVersion `
        -RuntimeVersion $RuntimeVersion `
        -PresentationVersion $PresentationVersion `
        -EvidenceDirectory $EvidenceDirectory `
        -Port $Port *>&1 | Tee-Object -FilePath $consolePath
    $scriptExitCode = $LASTEXITCODE
}
finally {
    $env:PRIVATE_WORK = $previousPrivateWork
}

if (-not (Test-Path -LiteralPath $consolePath)) {
    throw 'Boundary runner console file was not created.'
}

$consoleText = Get-Content -LiteralPath $consolePath -Raw
Copy-Item -LiteralPath $consolePath -Destination (Join-Path $EvidenceDirectory 'runner-console.txt') -Force
Remove-Item -LiteralPath $consolePath -Force

if ($scriptExitCode -ne 0) {
    throw "Boundary runner exited with code $scriptExitCode.`n$consoleText"
}
if ($consoleText -notmatch 'FINAL_BOUNDARY_GATE=PASS') {
    throw "Final boundary marker is missing.`n$consoleText"
}

@(
    "TARGET_FRAMEWORK=$TargetFramework"
    "SDK_VERSION=$SdkVersion"
    "RUNTIME_VERSION=$RuntimeVersion"
    "PRESENTATION_VERSION=$PresentationVersion"
    "PORT=$Port"
    'WINDOWS_BOUNDARY_MATRIX=PASS'
) | Set-Content -Encoding utf8 (Join-Path $EvidenceDirectory 'matrix-receipt.txt')

if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_OUTPUT)) {
    "evidence_directory=$EvidenceDirectory" | Out-File -Encoding utf8 -FilePath $env:GITHUB_OUTPUT -Append
}

Write-Host "WINDOWS_BOUNDARY_MATRIX=PASS target=$TargetFramework runtime=$RuntimeVersion"
