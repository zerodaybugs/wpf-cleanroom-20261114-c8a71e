[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][string]$ProgramPath
)

$ErrorActionPreference = 'Stop'
$ProgramPath = [IO.Path]::GetFullPath($ProgramPath)
$source = (Get-Content -LiteralPath $ProgramPath -Raw).Replace("`r`n","`n")

$oldLogon = @(
  '        STARTUPINFO startup = new()'
  '        {'
  '            cb = Marshal.SizeOf<STARTUPINFO>(),'
  '            lpDesktop = "winsta0\\default"'
  '        };'
  '        if (!CreateProcessWithLogonW('
  '            user,'
  '            domain,'
  '            password,'
  '            LogonWithProfile,'
  '            exe,'
  '            new StringBuilder(commandLine),'
  '            CreateUnicodeEnvironment,'
  '            IntPtr.Zero,'
  '            Path.GetDirectoryName(exe),'
  '            ref startup,'
  '            out PROCESS_INFORMATION processInfo))'
  '        {'
  '            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessWithLogonW");'
  '        }'
) -join "`n"

$newLogon = @(
  '        string? desktopName = Option(args, "--desktop");'
  '        STARTUPINFO startup = new()'
  '        {'
  '            cb = Marshal.SizeOf<STARTUPINFO>(),'
  '            lpDesktop = string.Equals(desktopName, "none", StringComparison.OrdinalIgnoreCase)'
  '                ? null'
  '                : (desktopName ?? "winsta0\\default")'
  '        };'
  '        PROCESS_INFORMATION processInfo;'
  '        string workingDirectory = Path.GetFullPath(Option(args, "--child-home") ?? Path.GetDirectoryName(exe) ?? Environment.CurrentDirectory);'
  '        Directory.CreateDirectory(workingDirectory);'
  '        IntPtr sanitizedEnvironment = BuildSanitizedEnvironment(workingDirectory, user, domain);'
  '        try'
  '        {'
  '            if (!CreateProcessWithLogonW('
  '                user,'
  '                domain,'
  '                password,'
  '                0,'
  '                exe,'
  '                new StringBuilder(commandLine),'
  '                CreateUnicodeEnvironment,'
  '                sanitizedEnvironment,'
  '                workingDirectory,'
  '                ref startup,'
  '                out processInfo))'
  '            {'
  '                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessWithLogonW");'
  '            }'
  '        }'
  '        finally'
  '        {'
  '            Marshal.FreeHGlobal(sanitizedEnvironment);'
  '        }'
) -join "`n"

if (-not $source.Contains($oldLogon)) {
  throw 'profile-free CreateProcessWithLogonW patch anchor missing'
}
$source = $source.Replace($oldLogon,$newLogon)

$oldQuote = '    private static string Quote(string value) => "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";'
$newQuote = '    private static string Quote(string value) => "\"" + value.Replace("\"", "\\\"") + "\"";'
if (-not $source.Contains($oldQuote)) { throw 'Windows command-line quote patch anchor missing' }
$source = $source.Replace($oldQuote,$newQuote)

$helperAnchor = '    private static void SetIntegrityLevel(IntPtr token, string sidText)'
$helperReplacement = @(
  '    private static IntPtr BuildSanitizedEnvironment(string workingDirectory, string user, string domain)'
  '    {'
  '        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);'
  '        string system32 = Path.Combine(windows, "System32");'
  '        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);'
  '        string dotnet = Path.Combine(programFiles, "dotnet");'
  '        string[] entries ='
  '        {'
  '            "APPDATA=" + workingDirectory,'
  '            "COMSPEC=" + Path.Combine(system32, "cmd.exe"),'
  '            "DOTNET_CLI_HOME=" + workingDirectory,'
  '            "DOTNET_NOLOGO=1",'
  '            "DOTNET_ROOT=" + dotnet,'
  '            "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1",'
  '            "HOME=" + workingDirectory,'
  '            "HOMEDRIVE=" + Path.GetPathRoot(workingDirectory),'
  '            "HOMEPATH=" + workingDirectory,'
  '            "LOCALAPPDATA=" + workingDirectory,'
  '            "PATH=" + string.Join(";", system32, windows, dotnet),'
  '            "SYSTEMROOT=" + windows,'
  '            "TEMP=" + workingDirectory,'
  '            "TMP=" + workingDirectory,'
  '            "USERDOMAIN=" + domain,'
  '            "USERNAME=" + user,'
  '            "USERPROFILE=" + workingDirectory,'
  '            "WINDIR=" + windows'
  '        };'
  '        string block = string.Join((char)0, entries.OrderBy(value => value, StringComparer.OrdinalIgnoreCase)) + "\0\0";'
  '        return Marshal.StringToHGlobalUni(block);'
  '    }'
  ''
  $helperAnchor
) -join "`n"

if (-not $source.Contains($helperAnchor)) {
  throw 'sanitized environment helper anchor missing'
}
$source = $source.Replace($helperAnchor,$helperReplacement)
Set-Content -LiteralPath $ProgramPath -Value $source -Encoding utf8NoBOM

$runPath = Join-Path (Split-Path -Parent $ProgramPath) 'run.ps1'
& (Join-Path $PSScriptRoot 'patch-wpf-ctrlv-dotnethost.ps1') -RunPath $runPath
