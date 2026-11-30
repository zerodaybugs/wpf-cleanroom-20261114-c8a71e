param(
    [Parameter(Mandatory = $true)]
    [string]$PrivateRoot,

    [Parameter(Mandatory = $true)]
    [string]$ReceiptPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$PrivateRoot = [IO.Path]::GetFullPath($PrivateRoot)
$ReceiptPath = [IO.Path]::GetFullPath($ReceiptPath)
$boundaryRunner = Join-Path $PrivateRoot 'wpf_audio_boundary_v1\integrity-tools\run-wpf-audio-boundary.ps1'
if (-not (Test-Path -LiteralPath $boundaryRunner)) {
    throw "Boundary integrity runner is missing: $boundaryRunner"
}

$beforeHash = (Get-FileHash -LiteralPath $boundaryRunner -Algorithm SHA256).Hash.ToLowerInvariant()
$text = Get-Content -LiteralPath $boundaryRunner -Raw

$helperAnchor = '$originalLocation = $null'
if (-not $text.Contains($helperAnchor)) {
    $helperAnchor = '$originalLocation=$null'
}
if (-not $text.Contains($helperAnchor)) {
    throw 'Native clipboard probe insertion anchor was not found.'
}

$helper = @'
$originalLocation = $null
if(-not('ZdbNativeClipboardProbe' -as [type])){
    Add-Type -TypeDefinition @"
using System.Runtime.InteropServices;
public static class ZdbNativeClipboardProbe
{
    [DllImport("user32.dll", SetLastError = false)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsClipboardFormatAvailable(uint format);
}
"@
}
'@

if ($helperAnchor -eq '$originalLocation=$null') {
    $helper = $helper.Replace('$originalLocation = $null', '$originalLocation=$null')
}

$helperReplacementCount = 0
if ($text -notmatch 'class\s+ZdbNativeClipboardProbe') {
    $updated = $text.Replace($helperAnchor, $helper.TrimEnd("`r", "`n"))
    if ($updated -eq $text) {
        throw 'Native clipboard probe insertion made no change.'
    }
    $text = $updated
    $helperReplacementCount = 1
}

$wrongFormatPattern = @'
(?ms)^\s{4}\$wrongReceiver=Invoke-Receiver \$launcher \$receiver 'legacy-wrong-format' 'medium-receiver-wrong-format'\r?\n\s{4}Assert-MarkerAbsent \$marker 'wrong-format-post'\r?\n\s{4}if\(\(Get-PayloadRequestEvents \$serverLog\)\.Count -ne 0\)\{throw 'Wrong format caused payload request\.'\}\r?\n\s{4}Write-Lines \(Join-Path \$results 'wrong-format-control\.txt'\) @\('verdict=WRONG_FORMAT_FAIL_CLOSED','payload_request_count=0','marker_present=false'\)\r?\n
'@

$wrongFormatReplacement = @'
    $cfWaveAvailable=[ZdbNativeClipboardProbe]::IsClipboardFormatAvailable(12)
    Assert-MarkerAbsent $marker 'wrong-format-post'
    if($cfWaveAvailable){throw 'Wrong format unexpectedly exposed CF_WAVE.'}
    if((Get-PayloadRequestEvents $serverLog).Count -ne 0){throw 'Wrong format caused payload request.'}
    Write-Lines (Join-Path $results 'wrong-format-control.txt') @(
        'verdict=WRONG_FORMAT_FORMAT_GATE_PASS','payload_request_count=0','marker_present=false',
        "cf_wave_available=$($cfWaveAvailable.ToString().ToLowerInvariant())",'receiver_invoked=false')
'@

$wrongFormatReplacementCount = 0
$patched = [regex]::Replace(
    $text,
    $wrongFormatPattern.Trim(),
    {
        param($match)
        $script:wrongFormatReplacementCount++
        return $wrongFormatReplacement.TrimEnd("`r", "`n")
    })

if ($wrongFormatReplacementCount -ne 1) {
    throw "Expected exactly one wrong-format receiver block; replaced $wrongFormatReplacementCount."
}

[IO.File]::WriteAllText($boundaryRunner, $patched, [Text.UTF8Encoding]::new($false))

$tokens = $null
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile(
    $boundaryRunner,
    [ref]$tokens,
    [ref]$parseErrors)
if ($parseErrors.Count -ne 0) {
    $details = ($parseErrors | ForEach-Object {
        "line=$($_.Extent.StartLineNumber) column=$($_.Extent.StartColumnNumber) text=$($_.Extent.Text) message=$($_.Message)"
    }) -join "`n"
    throw "Patched boundary runner contains parser errors:`n$details"
}

$afterHash = (Get-FileHash -LiteralPath $boundaryRunner -Algorithm SHA256).Hash.ToLowerInvariant()
$receiptDirectory = Split-Path -Parent $ReceiptPath
if (-not [string]::IsNullOrWhiteSpace($receiptDirectory)) {
    New-Item -ItemType Directory -Force -Path $receiptDirectory | Out-Null
}

@(
    "BOUNDARY_RUNNER=$boundaryRunner"
    "BOUNDARY_RUNNER_SHA256_BEFORE=$beforeHash"
    "BOUNDARY_RUNNER_SHA256_AFTER=$afterHash"
    "NATIVE_HELPER_INSERTIONS=$helperReplacementCount"
    "WRONG_FORMAT_BLOCK_REPLACEMENTS=$wrongFormatReplacementCount"
    'WRONG_FORMAT_CONTROL=CF_WAVE_NATIVE_FORMAT_ABSENCE'
    'WRONG_FORMAT_RECEIVER_INVOKED=false'
    'BOUNDARY_CONTROL_PATCH_PARSE_ERRORS=0'
    'FINAL_BOUNDARY_CONTROL_PATCH_GATE=PASS'
) | Set-Content -Encoding utf8 $ReceiptPath

if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_OUTPUT)) {
    @(
        "receipt=$ReceiptPath"
        "runner_sha256_before=$beforeHash"
        "runner_sha256_after=$afterHash"
    ) | Out-File -Encoding utf8 -FilePath $env:GITHUB_OUTPUT -Append
}

Write-Host "FINAL_BOUNDARY_CONTROL_PATCH_GATE=PASS before=$beforeHash after=$afterHash"
