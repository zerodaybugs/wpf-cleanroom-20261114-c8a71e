[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][string]$RunPath
)

$ErrorActionPreference = 'Stop'
$RunPath = [IO.Path]::GetFullPath($RunPath)
$runText = (Get-Content -LiteralPath $RunPath -Raw).Replace("`r`n","`n")

$oldServer = @(
  "  `$harness=Join-Path `$shared 'Harness\Harness.exe'"
  "  `$sink=Join-Path `$shared 'NtlmProtectedSink\NtlmProtectedSink.exe'"
  "  `$ready=Join-Path `$shared 'server-ready.json'"
  "  `$serverLog=Join-Path `$shared 'server-requests.jsonl'"
  "  & `$harness user-launch --user `$attacker --domain `$env:COMPUTERNAME --password `$password --receipt `$serverLaunch --wait false --exe `$sink -- --prefix `$prefix --protected `$protectedFile --protected-sha256 `$secretHash --cursor `$cursor --ready `$ready --log `$serverLog --exfil-dir `$exfil"
  "  if(`$LASTEXITCODE -ne 0){ throw 'attacker server launch failed' }"
  "  Wait-File `$ready 20"
  "  Copy-Item `$ready (Join-Path `$evidence 'server-ready.json')"
) -join "`n"

$newServer = @(
  "  `$harness=Join-Path `$shared 'Harness\Harness.exe'"
  "  `$sink=Join-Path `$shared 'NtlmProtectedSink\NtlmProtectedSink.exe'"
  "  `$ready=Join-Path `$shared 'server-ready.json'"
  "  `$serverLog=Join-Path `$shared 'server-requests.jsonl'"
  "  `$serverFatal=Join-Path `$shared 'server-fatal.txt'"
  "  `$env:WPF_SINK_FATAL_PATH=`$serverFatal"
  "  & `$harness user-launch --user `$attacker --domain `$env:COMPUTERNAME --password `$password --receipt `$serverLaunch --wait false --exe `$sink -- --prefix `$prefix --protected `$protectedFile --protected-sha256 `$secretHash --cursor `$cursor --ready `$ready --log `$serverLog --exfil-dir `$exfil"
  "  if(`$LASTEXITCODE -ne 0){ throw 'attacker server launch failed' }"
  "  `$serverDeadline=[DateTime]::UtcNow.AddSeconds(20)"
  "  while(-not(Test-Path `$ready) -and [DateTime]::UtcNow -lt `$serverDeadline){ Start-Sleep -Milliseconds 250 }"
  "  if(-not(Test-Path `$ready)){"
  "    if(Test-Path `$serverFatal){ Copy-Item `$serverFatal `$evidence -Force }"
  "    throw 'attacker server did not become ready; fatal receipt preserved when available'"
  "  }"
  "  Remove-Item Env:\WPF_SINK_FATAL_PATH -ErrorAction SilentlyContinue"
  "  Copy-Item `$ready (Join-Path `$evidence 'server-ready.json')"
) -join "`n"

if (-not $runText.Contains($oldServer)) {
  throw 'attacker server launch patch anchor missing'
}
$runText = $runText.Replace($oldServer,$newServer)
Set-Content -LiteralPath $RunPath -Value $runText -Encoding utf8NoBOM
