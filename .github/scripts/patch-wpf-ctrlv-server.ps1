[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][string]$RunPath
)

$ErrorActionPreference = 'Stop'
$RunPath = [IO.Path]::GetFullPath($RunPath)
$runText = (Get-Content -LiteralPath $RunPath -Raw).Replace("`r`n","`n")

$oldServer = @(
  "  `$harness=Join-Path `$shared 'Harness\\Harness.exe'"
  "  `$sink=Join-Path `$shared 'NtlmProtectedSink\\NtlmProtectedSink.exe'"
  "  `$ready=Join-Path `$shared 'server-ready.json'"
  "  `$serverLog=Join-Path `$shared 'server-requests.jsonl'"
  "  & `$harness user-launch --user `$attacker --domain `$env:COMPUTERNAME --password `$password --receipt `$serverLaunch --wait false --exe `$sink -- --prefix `$prefix --protected `$protectedFile --protected-sha256 `$secretHash --cursor `$cursor --ready `$ready --log `$serverLog --exfil-dir `$exfil"
  "  if(`$LASTEXITCODE -ne 0){ throw 'attacker server launch failed' }"
  "  Wait-File `$ready 20"
  "  Copy-Item `$ready (Join-Path `$evidence 'server-ready.json')"
) -join "`n"

$newServer = @(
  "  `$harness=Join-Path `$shared 'Harness\\Harness.exe'"
  "  `$sink=Join-Path `$shared 'NtlmProtectedSink\\NtlmProtectedSink.exe'"
  "  `$ready=Join-Path `$shared 'server-ready.json'"
  "  `$serverLog=Join-Path `$shared 'server-requests.jsonl'"
  "  `$serverStdout=Join-Path `$shared 'server.stdout.txt'"
  "  `$serverStderr=Join-Path `$shared 'server.stderr.txt'"
  "  `$serverExit=Join-Path `$shared 'server.exit.txt'"
  "  `$serverWrapper=Join-Path `$shared 'start-server.ps1'"
  "  `$wrapperLines=@("
  "    '[CmdletBinding()]'"
  "    'param([Parameter(Mandatory=`$true)][string]`$Sink,[Parameter(Mandatory=`$true)][string]`$Prefix,[Parameter(Mandatory=`$true)][string]`$Protected,[Parameter(Mandatory=`$true)][string]`$ProtectedSha256,[Parameter(Mandatory=`$true)][string]`$Cursor,[Parameter(Mandatory=`$true)][string]`$Ready,[Parameter(Mandatory=`$true)][string]`$Log,[Parameter(Mandatory=`$true)][string]`$ExfilDir,[Parameter(Mandatory=`$true)][string]`$Stdout,[Parameter(Mandatory=`$true)][string]`$Stderr,[Parameter(Mandatory=`$true)][string]`$Exit)'"
  "    '`$ErrorActionPreference=''Continue'''"
  "    '& `$Sink --prefix `$Prefix --protected `$Protected --protected-sha256 `$ProtectedSha256 --cursor `$Cursor --ready `$Ready --log `$Log --exfil-dir `$ExfilDir 1> `$Stdout 2> `$Stderr'"
  "    '`$LASTEXITCODE | Set-Content -LiteralPath `$Exit -Encoding ascii'"
  "  )"
  "  [IO.File]::WriteAllLines(`$serverWrapper,`$wrapperLines,[Text.UTF8Encoding]::new(`$false))"
  "  `$pwshPath=(Get-Command pwsh.exe -ErrorAction Stop).Source"
  "  & `$harness user-launch --user `$attacker --domain `$env:COMPUTERNAME --password `$password --receipt `$serverLaunch --wait false --exe `$pwshPath -- -NoLogo -NoProfile -ExecutionPolicy Bypass -File `$serverWrapper -Sink `$sink -Prefix `$prefix -Protected `$protectedFile -ProtectedSha256 `$secretHash -Cursor `$cursor -Ready `$ready -Log `$serverLog -ExfilDir `$exfil -Stdout `$serverStdout -Stderr `$serverStderr -Exit `$serverExit"
  "  if(`$LASTEXITCODE -ne 0){ throw 'attacker server wrapper launch failed' }"
  "  `$serverDeadline=[DateTime]::UtcNow.AddSeconds(20)"
  "  while(-not(Test-Path `$ready) -and [DateTime]::UtcNow -lt `$serverDeadline){ Start-Sleep -Milliseconds 250 }"
  "  if(-not(Test-Path `$ready)){"
  "    foreach(`$diagnostic in @(`$serverStdout,`$serverStderr,`$serverExit,`$serverWrapper)){ if(Test-Path `$diagnostic){ Copy-Item `$diagnostic `$evidence -Force } }"
  "    throw 'attacker server did not become ready; diagnostics preserved'"
  "  }"
  "  Copy-Item `$ready (Join-Path `$evidence 'server-ready.json')"
) -join "`n"

if (-not $runText.Contains($oldServer)) {
  throw 'attacker server launch patch anchor missing'
}
$runText = $runText.Replace($oldServer,$newServer)
Set-Content -LiteralPath $RunPath -Value $runText -Encoding utf8NoBOM
