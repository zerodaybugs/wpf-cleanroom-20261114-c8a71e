[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][string]$RunPath
)

$ErrorActionPreference = 'Stop'
$RunPath = [IO.Path]::GetFullPath($RunPath)
$runText = (Get-Content -LiteralPath $RunPath -Raw).Replace("`r`n","`n")

$variableAnchor = @(
  "  `$harness=Join-Path `$shared 'Harness\Harness.exe'"
  "  `$sink=Join-Path `$shared 'NtlmProtectedSink\NtlmProtectedSink.exe'"
) -join "`n"
$variableReplacement = @(
  "  `$harness=Join-Path `$shared 'Harness\Harness.exe'"
  "  `$sink=Join-Path `$shared 'NtlmProtectedSink\NtlmProtectedSink.exe'"
  "  `$dotnetHost=(Get-Command dotnet.exe -ErrorAction Stop).Source"
  "  `$harnessDll=Join-Path `$shared 'Harness\Harness.dll'"
  "  `$sinkDll=Join-Path `$shared 'NtlmProtectedSink\NtlmProtectedSink.dll'"
) -join "`n"
if (-not $runText.Contains($variableAnchor)) { throw 'dotnet host variable anchor missing' }
$runText = $runText.Replace($variableAnchor,$variableReplacement)

$identityOld = '--wait true --timeout-seconds 30 --exe $harness -- identity --out $identityOut'
$identityNew = '--wait true --timeout-seconds 30 --desktop none --child-home $shared --exe $dotnetHost -- $harnessDll identity --out $identityOut'
if (-not $runText.Contains($identityOld)) { throw 'identity dotnet-host anchor missing' }
$runText = $runText.Replace($identityOld,$identityNew)

$serverOld = '--wait false --timeout-seconds 30 --exe $sink -- --prefix $prefix'
$serverNew = '--wait false --timeout-seconds 30 --desktop none --child-home $shared --exe $dotnetHost -- $sinkDll --prefix $prefix'
if (-not $runText.Contains($serverOld)) { throw 'sink dotnet-host anchor missing' }
$runText = $runText.Replace($serverOld,$serverNew)

$directOld = '--wait true --timeout-seconds 30 --exe $harness -- client --url'
$directNew = '--wait true --timeout-seconds 30 --desktop none --child-home $shared --exe $dotnetHost -- $harnessDll client --url'
if (-not $runText.Contains($directOld)) { throw 'direct-control dotnet-host anchor missing' }
$runText = $runText.Replace($directOld,$directNew)

$producerOld = '--wait true --timeout-seconds 30 --exe $harness -- @producerArgs'
$producerNew = '--wait true --timeout-seconds 30 --desktop winsta0\default --child-home $shared --exe $dotnetHost -- $harnessDll @producerArgs'
if (-not $runText.Contains($producerOld)) { throw 'producer dotnet-host anchor missing' }
$runText = $runText.Replace($producerOld,$producerNew)

Set-Content -LiteralPath $RunPath -Value $runText -Encoding utf8NoBOM
