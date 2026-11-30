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

if (-not (Test-Path -LiteralPath $PrivateRoot)) {
    throw "Private payload root is missing: $PrivateRoot"
}

$files = Get-ChildItem -LiteralPath $PrivateRoot -Recurse -File -Filter '*.ps1' | Sort-Object FullName
if ($files.Count -eq 0) {
    throw "No PowerShell files were found below: $PrivateRoot"
}

$receipt = [System.Collections.Generic.List[string]]::new()
$totalReplacements = 0
$patchedFileCount = 0

foreach ($file in $files) {
    $beforeHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $fileReplacements = 0

    for ($iteration = 1; $iteration -le 16; $iteration++) {
        $tokens = $null
        $parseErrors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile(
            $file.FullName,
            [ref]$tokens,
            [ref]$parseErrors)

        if ($parseErrors.Count -eq 0) {
            break
        }

        $repairable = @(
            $parseErrors |
                Where-Object {
                    $_.Message -like 'Variable reference is not valid*' -and
                    $_.Extent.Text -match '^\$([A-Za-z_][A-Za-z0-9_]*):$'
                } |
                ForEach-Object { $_.Extent.Text } |
                Sort-Object -Unique
        )

        if ($repairable.Count -eq 0) {
            $details = ($parseErrors | ForEach-Object {
                "line=$($_.Extent.StartLineNumber) column=$($_.Extent.StartColumnNumber) text=$($_.Extent.Text) message=$($_.Message)"
            }) -join "`n"
            throw "Unrepairable PowerShell parser errors remain in $($file.FullName):`n$details"
        }

        $text = Get-Content -LiteralPath $file.FullName -Raw
        $changed = $false
        foreach ($badReference in $repairable) {
            if ($badReference -notmatch '^\$([A-Za-z_][A-Za-z0-9_]*):$') {
                continue
            }

            $variableName = $Matches[1]
            $replacement = '${' + $variableName + '}:'
            $updated = $text.Replace($badReference, $replacement)
            if ($updated -ne $text) {
                $occurrences = ([regex]::Matches($text, [regex]::Escape($badReference))).Count
                $text = $updated
                $fileReplacements += $occurrences
                $totalReplacements += $occurrences
                $changed = $true
            }
        }

        if (-not $changed) {
            throw "Parser repair made no progress for: $($file.FullName)"
        }

        [IO.File]::WriteAllText($file.FullName, $text, [Text.UTF8Encoding]::new($false))

        if ($iteration -eq 16) {
            throw "Parser repair iteration limit was reached for: $($file.FullName)"
        }
    }

    $finalTokens = $null
    $finalErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile(
        $file.FullName,
        [ref]$finalTokens,
        [ref]$finalErrors)
    if ($finalErrors.Count -ne 0) {
        $details = ($finalErrors | ForEach-Object {
            "line=$($_.Extent.StartLineNumber) column=$($_.Extent.StartColumnNumber) text=$($_.Extent.Text) message=$($_.Message)"
        }) -join "`n"
        throw "PowerShell parser errors remain in $($file.FullName):`n$details"
    }

    $afterHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($fileReplacements -gt 0) {
        $patchedFileCount++
    }

    $relative = [IO.Path]::GetRelativePath($PrivateRoot, $file.FullName).Replace('\', '/')
    $receipt.Add("FILE=$relative BEFORE=$beforeHash AFTER=$afterHash REPLACEMENTS=$fileReplacements PARSE_ERRORS=0")
}

$receiptDirectory = Split-Path -Parent $ReceiptPath
if (-not [string]::IsNullOrWhiteSpace($receiptDirectory)) {
    New-Item -ItemType Directory -Force -Path $receiptDirectory | Out-Null
}

@(
    "PRIVATE_ROOT=$PrivateRoot"
    "FILES_VALIDATED=$($files.Count)"
    "FILES_PATCHED=$patchedFileCount"
    "TOTAL_REPLACEMENTS=$totalReplacements"
    'FINAL_PRIVATE_PARSER_GATE=PASS'
) + $receipt | Set-Content -Encoding utf8 $ReceiptPath

if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_OUTPUT)) {
    @(
        "receipt=$ReceiptPath"
        "files_validated=$($files.Count)"
        "files_patched=$patchedFileCount"
        "total_replacements=$totalReplacements"
    ) | Out-File -Encoding utf8 -FilePath $env:GITHUB_OUTPUT -Append
}

Write-Host "FINAL_PRIVATE_PARSER_GATE=PASS files=$($files.Count) patched=$patchedFileCount replacements=$totalReplacements"
