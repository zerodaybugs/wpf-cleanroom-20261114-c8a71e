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

$payloadWork = Split-Path -Parent $runnerOriginal
$payloadIntegrityTools = Join-Path $payloadWork 'integrity-tools'
$payloadIntegrityRunner = Join-Path $payloadIntegrityTools 'run-wpf-audio-boundary.ps1'
if (-not (Test-Path -LiteralPath $payloadIntegrityRunner)) {
    throw "Payload integrity runner is missing: $payloadIntegrityRunner"
}

$runnerHashBefore = (Get-FileHash -LiteralPath $runnerOriginal -Algorithm SHA256).Hash.ToLowerInvariant()
$integrityHashBefore = (Get-FileHash -LiteralPath $payloadIntegrityRunner -Algorithm SHA256).Hash.ToLowerInvariant()

$compatibilityIntegrityTools = Join-Path $PrivateWork 'integrity-tools'
if (Test-Path -LiteralPath $compatibilityIntegrityTools) {
    Remove-Item -LiteralPath $compatibilityIntegrityTools -Recurse -Force
}
Copy-Item -LiteralPath $payloadIntegrityTools -Destination $compatibilityIntegrityTools -Recurse -Force
$compatibilityIntegrityRunner = Join-Path $compatibilityIntegrityTools 'run-wpf-audio-boundary.ps1'
if (-not (Test-Path -LiteralPath $compatibilityIntegrityRunner)) {
    throw "Compatibility integrity runner copy failed: $compatibilityIntegrityRunner"
}

# Normalize every private PowerShell file, not only the top-level runner. The
# payload contains legacy double-quoted strings such as "$name: value". In
# PowerShell 7 these are parsed as scoped-variable references and fail before
# the security harness runs. Bracing only those ambiguous references preserves
# the command semantics while making the exact payload executable on the
# current GitHub Windows runner.
$script:totalReplacements = 0
$patchedFiles = [System.Collections.Generic.List[string]]::new()
$parserReceiptLines = [System.Collections.Generic.List[string]]::new()
$normalizationRoots = @($payloadWork, $compatibilityIntegrityTools)
$normalizationFiles = $normalizationRoots |
    ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -File -Filter '*.ps1' } |
    Sort-Object FullName -Unique

if ($normalizationFiles.Count -eq 0) {
    throw 'No private PowerShell files were found for parser validation.'
}

$ambiguousVariablePattern = '\$(?!(?:global|local|script|private|using|env):)([A-Za-z_][A-Za-z0-9_]*):'
foreach ($file in $normalizationFiles) {
    $beforeHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $text = Get-Content -LiteralPath $file.FullName -Raw
    $fileReplacements = 0
    $patchedText = [regex]::Replace(
        $text,
        $ambiguousVariablePattern,
        {
            param($match)
            $script:totalReplacements++
            $fileReplacements++
            return '${' + $match.Groups[1].Value + '}:'
        })

    if ($fileReplacements -gt 0) {
        [IO.File]::WriteAllText($file.FullName, $patchedText, [Text.UTF8Encoding]::new($false))
        $patchedFiles.Add($file.FullName)
    }

    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -ne 0) {
        $details = ($parseErrors | ForEach-Object {
            "line=$($_.Extent.StartLineNumber) column=$($_.Extent.StartColumnNumber) text=$($_.Extent.Text) message=$($_.Message)"
        }) -join "`n"
        throw "Private PowerShell file still contains parser errors after normalization: $($file.FullName)`n$details"
    }

    $afterHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $parserReceiptLines.Add("FILE=$($file.FullName) BEFORE=$beforeHash AFTER=$afterHash REPLACEMENTS=$fileReplacements PARSE_ERRORS=0")
}

$parserReceiptPath = Join-Path $EvidenceDirectory 'runner-parser-receipt.txt'
@(
    "FILES_VALIDATED=$($normalizationFiles.Count)"
    "FILES_PATCHED=$($patchedFiles.Count)"
    "TOTAL_REPLACEMENTS=$($script:totalReplacements)"
    'FINAL_PARSER_GATE=PASS'
) + $parserReceiptLines | Set-Content -Encoding utf8 $parserReceiptPath

$runnerHashAfter = (Get-FileHash -LiteralPath $runnerOriginal -Algorithm SHA256).Hash.ToLowerInvariant()
$integrityHashAfter = (Get-FileHash -LiteralPath $payloadIntegrityRunner -Algorithm SHA256).Hash.ToLowerInvariant()
$compatibilityIntegrityHash = (Get-FileHash -LiteralPath $compatibilityIntegrityRunner -Algorithm SHA256).Hash.ToLowerInvariant()

$layoutReceipt = Join-Path $EvidenceDirectory 'runner-layout-receipt.txt'
@(
    "RUNNER_SHA256_BEFORE=$runnerHashBefore"
    "RUNNER_SHA256_AFTER=$runnerHashAfter"
    "INTEGRITY_RUNNER_SHA256_BEFORE=$integrityHashBefore"
    "INTEGRITY_RUNNER_SHA256_AFTER=$integrityHashAfter"
    "COMPATIBILITY_INTEGRITY_RUNNER_SHA256=$compatibilityIntegrityHash"
    "PRIVATE_WORK=$PrivateWork"
    "PAYLOAD_WORK=$payloadWork"
    'RUNNER_LAYOUT_GATE=PASS'
) | Set-Content -Encoding utf8 $layoutReceipt

$consolePath = Join-Path ([IO.Path]::GetTempPath()) ("wpf-audio-boundary-console-{0}.txt" -f [Guid]::NewGuid().ToString('N'))
$previousPrivateWork = $env:PRIVATE_WORK
$invocationError = $null
$scriptExitCode = 0
try {
    $env:PRIVATE_WORK = $PrivateWork
    $global:LASTEXITCODE = 0
    & $runnerOriginal `
        -TargetFramework $TargetFramework `
        -SdkVersion $SdkVersion `
        -RuntimeVersion $RuntimeVersion `
        -PresentationVersion $PresentationVersion `
        -EvidenceDirectory $EvidenceDirectory `
        -Port $Port *>&1 | Tee-Object -FilePath $consolePath
    $scriptExitCode = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
}
catch {
    $invocationError = $_
    ($_ | Out-String) | Add-Content -Encoding utf8 $consolePath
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

if ($null -ne $invocationError) {
    throw "Boundary runner threw an exception.`n$consoleText"
}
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
    "PARSER_REPLACEMENTS=$($script:totalReplacements)"
    'WINDOWS_BOUNDARY_MATRIX=PASS'
) | Set-Content -Encoding utf8 (Join-Path $EvidenceDirectory 'matrix-receipt.txt')

if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_OUTPUT)) {
    "evidence_directory=$EvidenceDirectory" | Out-File -Encoding utf8 -FilePath $env:GITHUB_OUTPUT -Append
}

Write-Host "WINDOWS_BOUNDARY_MATRIX=PASS target=$TargetFramework runtime=$RuntimeVersion parserReplacements=$($script:totalReplacements)"
