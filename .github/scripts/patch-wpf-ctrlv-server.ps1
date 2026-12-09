[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][string]$RunPath
)

$ErrorActionPreference = 'Stop'
$RunPath = [IO.Path]::GetFullPath($RunPath)
$payloadRoot = Split-Path -Parent $RunPath
$runText = (Get-Content -LiteralPath $RunPath -Raw).Replace("`r`n","`n")

$sinkSourcePath = Join-Path $payloadRoot 'NtlmProtectedSink.cs'
$sinkSource = (Get-Content -LiteralPath $sinkSourcePath -Raw).Replace("`r`n","`n")
$oldCatch = @(
  '        catch (Exception ex)'
  '        {'
  '            Console.Error.WriteLine(ex);'
  '            return 1;'
  '        }'
) -join "`n"
$newCatch = @(
  '        catch (Exception ex)'
  '        {'
  '            Console.Error.WriteLine(ex);'
  '            string? fatalPath = Environment.GetEnvironmentVariable("WPF_SINK_FATAL_PATH");'
  '            if (!string.IsNullOrWhiteSpace(fatalPath))'
  '            {'
  '                try'
  '                {'
  '                    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(fatalPath))!);'
  '                    File.WriteAllText(fatalPath, ex.ToString() + Environment.NewLine, new UTF8Encoding(false));'
  '                }'
  '                catch { }'
  '            }'
  '            return 1;'
  '        }'
) -join "`n"
if (-not $sinkSource.Contains($oldCatch)) {
  throw 'sink fatal-receipt patch anchor missing'
}
$sinkSource = $sinkSource.Replace($oldCatch,$newCatch)
Set-Content -LiteralPath $sinkSourcePath -Value $sinkSource -Encoding utf8NoBOM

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
